'use strict';

(function initNis2Portal() {
  let portalToken = '';
  let workspaceData = null;

  const toastEl = document.getElementById('toast');
  function showToast(msg) {
    toastEl.textContent = String(msg);
    toastEl.classList.add('show');
    setTimeout(() => toastEl.classList.remove('show'), 3500);
  }

  async function portalApi(method, url, body) {
    const headers = {};
    if (portalToken) headers['X-Portal-Token'] = portalToken;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(url, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const data = await res.json();
    if (!res.ok) throw new Error((data && data.error) || `HTTP ${res.status}`);
    return data;
  }

  async function loadWorkspace() {
    workspaceData = await portalApi('GET', '/api/portal/workspace');
    document.getElementById('portal-role-heading').textContent =
      `${workspaceData.partnerRole} — ${workspaceData.partnerName}`;
    document.getElementById('portal-workspace-out').textContent = JSON.stringify(workspaceData, null, 2);
  }

  document.getElementById('portal-auth-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const res = await portalApi('POST', '/api/portal/auth', {
        inviteId: document.getElementById('portal-invite-id').value,
        pin: document.getElementById('portal-pin').value,
      });
      portalToken = res.token;
      showToast(`Authenticated as ${res.partnerRole}`);
      await loadWorkspace();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('btn-supplier-attest').addEventListener('click', async () => {
    try {
      await portalApi('POST', '/api/portal/supplier-attest', {
        hasSecuritySlaClause: true,
        hasIncidentNotify24hClause: true,
        iso27001OrSoc2Verified: true,
        attestationNotes: 'Art. 21(2)(d) supplier compliance attested via external portal',
      });
      showToast('Supplier security attestation submitted');
      await loadWorkspace();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('btn-director-train').addEventListener('click', async () => {
    try {
      await portalApi('POST', '/api/portal/board-training', {
        trainingCourseRef: 'NIS2-ART20-EXEC-2026',
      });
      showToast('Art. 20 executive training confirmed');
      await loadWorkspace();
    } catch (err) {
      showToast(err.message);
    }
  });
})();
