'use strict';

(function initCmmcPortal() {
  let portalToken = '';

  const banner = document.getElementById('portalBanner');
  const loginForm = document.getElementById('formPortalLogin');
  const workspacePanel = document.getElementById('portalWorkspacePanel');
  const enclaveTitle = document.getElementById('portalEnclaveTitle');
  const enclaveSummary = document.getElementById('portalEnclaveSummary');
  const rfiForm = document.getElementById('formPortalRfi');
  const rfiBody = document.getElementById('portalRfiBody');

  function setBanner(msg, isDanger) {
    banner.textContent = msg;
    banner.className = isDanger ? 'status-banner danger' : 'status-banner';
  }

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  async function loadWorkspace() {
    const res = await fetch('/api/portal/workspace', {
      headers: { 'X-Portal-Token': portalToken },
    });
    const data = await res.json();
    if (!res.ok) {
      setBanner(data.error || 'Failed to load portal workspace', true);
      return;
    }
    workspacePanel.className = 'panel view-section active';
    enclaveTitle.textContent = `${data.enclave.name} (${data.enclave.cageCode}) — ${data.assessorRole}`;
    enclaveSummary.textContent = JSON.stringify(
      {
        enclave: data.enclave,
        gate: data.gate,
        poams: data.poams,
        vaultEvidence: data.vaultEvidence,
      },
      null,
      2
    );

    clearNode(rfiBody);
    for (const rfi of data.rfis || []) {
      const tr = document.createElement('tr');
      const cells = [rfi.id, rfi.controlId || 'GENERAL', rfi.status, rfi.question];
      for (const text of cells) {
        const td = document.createElement('td');
        td.textContent = String(text);
        tr.appendChild(td);
      }
      rfiBody.appendChild(tr);
    }
  }

  loginForm.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const inviteId = document.getElementById('portalInviteId').value.trim();
    const pin = document.getElementById('portalPin').value.trim();
    const res = await fetch('/api/portal/auth', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ inviteId, pin }),
    });
    const data = await res.json();
    if (!res.ok) {
      setBanner(data.error || 'Authentication failed', true);
      return;
    }
    portalToken = data.token;
    setBanner(`Authenticated as ${data.invite.assessorRole} (${data.invite.recipientOrg})`, false);
    await loadWorkspace();
  });

  rfiForm.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const controlId = document.getElementById('rfiControlId').value.trim();
    const question = document.getElementById('rfiQuestion').value.trim();
    const res = await fetch('/api/portal/rfis', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Portal-Token': portalToken,
      },
      body: JSON.stringify({ controlId, question }),
    });
    const data = await res.json();
    if (!res.ok) {
      setBanner(data.error || 'Failed to submit RFI', true);
      return;
    }
    document.getElementById('rfiQuestion').value = '';
    setBanner(`Submitted RFI ${data.id}`, false);
    await loadWorkspace();
  });
})();
