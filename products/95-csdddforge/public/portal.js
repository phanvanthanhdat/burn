'use strict';

(function initCsdddPortal() {
  let activeToken = null;
  const statusEl = document.getElementById('portalStatus');
  const workspaceEl = document.getElementById('portalWorkspace');

  function clearEl(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  async function loadWorkspace() {
    if (!activeToken) return;
    const res = await fetch('/api/portal/workspace', {
      headers: { authorization: `Bearer ${activeToken}` },
    });
    const data = await res.json();
    if (!res.ok) {
      statusEl.textContent = `Access denied: ${data.error || res.status}`;
      return;
    }
    clearEl(workspaceEl);
    const title = document.createElement('h2');
    title.textContent = `${data.partnerName} (${data.partnerRole}) — ${data.entityName}`;
    workspaceEl.appendChild(title);

    const pre = document.createElement('pre');
    pre.textContent = JSON.stringify(data, null, 2);
    workspaceEl.appendChild(pre);
  }

  document.getElementById('portalLoginForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const res = await fetch('/api/portal/login', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        inviteId: document.getElementById('portalInviteId').value.trim(),
        pin: document.getElementById('portalPin').value.trim(),
      }),
    });
    const data = await res.json();
    if (!res.ok) {
      statusEl.textContent = `Login failed: ${data.error || res.status}`;
      return;
    }
    activeToken = data.token;
    statusEl.textContent = `Authenticated as ${data.partnerName} (${data.partnerRole})`;
    await loadWorkspace();
  });

  document.getElementById('portalResponseForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    if (!activeToken) {
      statusEl.textContent = 'Authenticate first before submitting CAP evidence.';
      return;
    }
    const res = await fetch('/api/portal/responses', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${activeToken}`,
      },
      body: JSON.stringify({
        impactId: document.getElementById('respImpactId').value.trim(),
        note: document.getElementById('respNote').value.trim(),
      }),
    });
    const data = await res.json();
    if (!res.ok) {
      statusEl.textContent = `Submission rejected: ${data.error || res.status}`;
      return;
    }
    statusEl.textContent = `Submitted evidence note ${data.id}`;
    await loadWorkspace();
  });
})();
