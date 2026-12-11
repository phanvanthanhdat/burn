'use strict';

(function () {
  let portalToken = null;
  const statusEl = document.getElementById('portalStatus');
  const workspaceSection = document.getElementById('workspaceSection');
  const workspaceTitle = document.getElementById('workspaceTitle');
  const workspaceJson = document.getElementById('workspaceJson');

  function setStatus(msg, isError = false) {
    statusEl.textContent = msg;
    statusEl.style.borderColor = isError ? '#ef4444' : '#243456';
  }

  async function portalApi(method, url, body) {
    const headers = {};
    if (portalToken) headers.Authorization = `Bearer ${portalToken}`;
    const opts = { method, headers };
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(url, opts);
    const data = await res.json();
    if (!res.ok) throw new Error(`${data.code || res.status}: ${data.error}`);
    return data;
  }

  async function loadWorkspace() {
    const ws = await portalApi('GET', '/api/portal/workspace');
    workspaceTitle.textContent = `${ws.partnerName} (${ws.stakeholderType}) — ${ws.operator.legalName}`;
    workspaceJson.textContent = JSON.stringify(ws, null, 2);
    workspaceSection.classList.add('active');
  }

  document.getElementById('portalLoginForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const body = Object.fromEntries(new FormData(ev.target).entries());
    try {
      const session = await portalApi('POST', '/api/portal/login', body);
      portalToken = session.token;
      setStatus(`Authenticated as ${session.partnerName} (${session.stakeholderType}).`);
      await loadWorkspace();
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById('portalRepairForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const body = Object.fromEntries(new FormData(ev.target).entries());
    try {
      await portalApi('POST', '/api/portal/repairs', body);
      setStatus('Repair event logged onto EU ESPR Digital Product Passport.');
      await loadWorkspace();
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById('portalMessageForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const body = Object.fromEntries(new FormData(ev.target).entries());
    try {
      await portalApi('POST', '/api/portal/messages', body);
      ev.target.reset();
      setStatus('Message submitted to economic operator.');
      await loadWorkspace();
    } catch (err) {
      setStatus(err.message, true);
    }
  });
})();
