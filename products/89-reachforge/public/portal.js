'use strict';

(function () {
  let portalToken = null;

  const statusEl = document.getElementById('portalStatus');
  const loginCard = document.getElementById('portalLoginCard');
  const workspaceEl = document.getElementById('portalWorkspace');
  const logoutBtn = document.getElementById('portalLogoutBtn');

  function setStatus(msg) {
    statusEl.textContent = msg;
  }

  async function portalApi(method, path, body = null) {
    const headers = {};
    if (portalToken) headers['X-Portal-Token'] = portalToken;
    const opts = { method, headers };
    if (body !== null) {
      headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(path, opts);
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  async function refreshSession() {
    const data = await portalApi('GET', '/api/portal/session');
    document.getElementById('portalSupplierTitle').textContent = `${data.supplierName} (${data.supplierCode})`;
    document.getElementById('portalRequestedParts').textContent = `Requested Parts: ${(data.requestedParts || []).join(', ') || 'None'}`;
    const tbody = document.getElementById('portalDeclsBody');
    tbody.replaceChildren();
    for (const d of data.declarations || []) {
      const tr = document.createElement('tr');
      for (const val of [d.id, d.partNumber, d.reportingYear, d.ipcClass, d.revision, d.status, d.massBalanceDriftBps]) {
        const td = document.createElement('td');
        td.textContent = String(val ?? '');
        tr.appendChild(td);
      }
      tbody.appendChild(tr);
    }
  }

  document.getElementById('portalLoginForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const inviteCode = document.getElementById('portalInviteCode').value.trim();
      const pin = document.getElementById('portalPin').value.trim();
      const data = await portalApi('POST', '/api/portal/login', { inviteCode, pin });
      portalToken = data.token;
      loginCard.classList.add('hidden');
      workspaceEl.classList.remove('hidden');
      logoutBtn.classList.remove('hidden');
      setStatus(`Authenticated as ${data.supplier.supplierName}. Session expires ${data.expiresAt}.`);
      await refreshSession();
    } catch (err) {
      setStatus(`Authentication failed: ${err.message}`);
    }
  });

  logoutBtn.addEventListener('click', () => {
    portalToken = null;
    loginCard.classList.remove('hidden');
    workspaceEl.classList.add('hidden');
    logoutBtn.classList.add('hidden');
    setStatus('Portal session cleared.');
  });

  document.getElementById('portalFmdForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const massUg = Number(document.getElementById('pPartMassUg').value);
      const subUg = Number(document.getElementById('pSubMassUg').value);
      await portalApi('POST', '/api/portal/declarations', {
        partNumber: document.getElementById('pPartNumber').value.trim(),
        reportingYear: 2026,
        ipcClass: 'CLASS_D',
        partTotalMassUg: massUg,
        signatoryName: document.getElementById('pSignatory').value.trim(),
        safeUseInstructions: document.getElementById('pSafeUse').value.trim(),
        materials: [
          {
            materialName: document.getElementById('pMaterialName').value.trim(),
            homogeneousMaterialMassUg: massUg,
            substances: [
              {
                casNumber: document.getElementById('pCasNumber').value.trim(),
                substanceMassUg: subUg,
              },
            ],
          },
        ],
      });
      setStatus('IPC-1752A FMD submitted successfully for compliance verification.');
      await refreshSession();
    } catch (err) {
      setStatus(`FMD submission error: ${err.message}`);
    }
  });

  document.getElementById('portalEvidenceForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await portalApi('POST', '/api/portal/evidence', {
        docType: 'ISO17025_LAB_REPORT',
        title: document.getElementById('pDocTitle').value.trim(),
        content: document.getElementById('pDocContent').value.trim(),
      });
      setStatus('Lab evidence encrypted with AES-256-GCM and stored in vault.');
      await refreshSession();
    } catch (err) {
      setStatus(`Evidence upload failed: ${err.message}`);
    }
  });
})();
