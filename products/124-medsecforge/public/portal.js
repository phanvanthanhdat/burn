'use strict';

(function () {
  const $ = (id) => document.getElementById(id);
  let portalToken = '';

  const params = new URLSearchParams(window.location.search);
  if (params.get('inviteId')) $('portalInviteId').value = params.get('inviteId');

  function td(text) {
    const cell = document.createElement('td');
    cell.textContent = text === null || text === undefined ? '' : String(text);
    return cell;
  }

  async function loadPortalView() {
    const res = await fetch('/api/portal/view', {
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);

    const d = data.deviceLine;
    $('portalSummary').textContent = `${d.name} | FDA ${d.fdaSubmissionId} (${d.fdaDeviceClass}) | UDI-DI ${d.udiDi} | MDS2 ${d.mds2DocId} | Gate: ${data.gate.decision}`;

    const rows = (data.iomtNodes || []).map((n) => {
      const tr = document.createElement('tr');
      tr.append(
        td(n.name),
        td(n.vlanSegment),
        td(n.dedicatedIomtVlanIsolated ? 'YES' : 'NO'),
        td(n.tls13ClinicalTelemetry ? 'YES' : 'NO'),
        td(n.signedSecureBootEnabled ? 'YES' : 'NO'),
        td(n.approvalStatus)
      );
      return tr;
    });
    $('portalNodesTbody').replaceChildren(...rows);
    $('portalStatus').textContent = `Authenticated as ${data.portalAudience} (${data.recipientName}).`;
  }

  $('btnPortalLogin').addEventListener('click', async () => {
    try {
      const res = await fetch('/api/portal/authenticate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          inviteId: $('portalInviteId').value.trim(),
          pin: $('portalPin').value.trim(),
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      portalToken = data.token;
      await loadPortalView();
    } catch (err) {
      $('portalStatus').textContent = `Portal authentication failed: ${err.message}`;
    }
  });
})();
