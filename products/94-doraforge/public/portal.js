'use strict';

(function initDoraPortal() {
  let portalToken = null;
  const statusEl = document.getElementById('portalStatus');
  const workspaceEl = document.getElementById('portalWorkspaceOutput');

  function setStatus(msg) {
    statusEl.textContent = msg;
  }

  async function refreshWorkspace() {
    if (!portalToken) return;
    const res = await fetch('/api/portal/workspace', {
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    const data = await res.json();
    if (!res.ok) {
      setStatus(`Workspace error: ${data.error || res.status}`);
      return;
    }
    workspaceEl.textContent = JSON.stringify(data, null, 2);
  }

  document.getElementById('portalLoginForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const inviteId = document.getElementById('inviteIdInput').value.trim();
    const pin = document.getElementById('pinInput').value.trim();
    try {
      const res = await fetch('/api/portal/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ inviteId, pin }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      portalToken = data.token;
      setStatus(`Authenticated as ${data.partnerName} (${data.partnerRole})`);
      await refreshWorkspace();
    } catch (err) {
      setStatus(`Login failed: ${err.message}`);
    }
  });

  document.getElementById('portalSubmitForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    if (!portalToken) {
      setStatus('Please authenticate first.');
      return;
    }
    const fd = new FormData(e.target);
    const body = Object.fromEntries(fd.entries());
    if (!body.contractId) delete body.contractId;
    try {
      const res = await fetch('/api/portal/submissions', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${portalToken}`,
        },
        body: JSON.stringify(body),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      setStatus(`Submission recorded: ${data.id}`);
      e.target.reset();
      await refreshWorkspace();
    } catch (err) {
      setStatus(`Submission blocked: ${err.message}`);
    }
  });
})();
