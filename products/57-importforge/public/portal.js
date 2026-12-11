(function () {
  'use strict';

  const slug = window.location.pathname.replace(/^\/portal\//, '').replace(/\/+$/, '');
  const state = { token: '', overview: null };

  function byId(id) {
    return document.getElementById(id);
  }

  function clearEl(el) {
    while (el && el.firstChild) el.removeChild(el.firstChild);
  }

  function cell(text) {
    const td = document.createElement('td');
    td.textContent = text === null || text === undefined ? '' : String(text);
    return td;
  }

  function showBanner(msg) {
    const b = byId('portal-banner');
    b.textContent = msg;
    b.classList.remove('hidden');
  }

  async function portalFetch(endpoint, options = {}) {
    const headers = { ...(options.headers || {}) };
    if (state.token) headers.Authorization = `Bearer ${state.token}`;
    if (options.body && !headers['Content-Type']) headers['Content-Type'] = 'application/json';
    const res = await fetch(`/api/portal/${encodeURIComponent(slug)}${endpoint}`, { ...options, headers });
    const json = await res.json();
    if (!res.ok) throw new Error(json.error || json.code || `HTTP ${res.status}`);
    return json;
  }

  async function initMeta() {
    try {
      const meta = await portalFetch('/meta');
      byId('portal-heading').textContent = `${meta.customerName} — Data Import Portal`;
      byId('portal-subheading').textContent = `Powered by ${meta.workspaceName}`;
    } catch (err) {
      showBanner(`Portal unavailable: ${err.message}`);
    }
  }

  function renderWorkspace() {
    const ov = state.overview;
    if (!ov) return;
    byId('portal-lock-panel').classList.add('hidden');
    byId('portal-workspace').classList.remove('hidden');

    const sel = byId('portal-bp-select');
    clearEl(sel);
    for (const bp of ov.blueprints || []) {
      const opt = document.createElement('option');
      opt.value = bp.blueprintKey;
      opt.textContent = `${bp.name} (${bp.blueprintKey})`;
      sel.appendChild(opt);
    }

    const sBody = byId('portal-sessions-body');
    clearEl(sBody);
    for (const s of ov.sessions || []) {
      const tr = document.createElement('tr');
      tr.appendChild(cell(s.id));
      tr.appendChild(cell(s.blueprintKey));
      tr.appendChild(cell(s.status));
      tr.appendChild(cell(`${s.validCount} / ${s.totalRows}`));
      tr.appendChild(cell(s.quarantineCount));
      const actTd = document.createElement('td');
      if (s.status === 'validated') {
        const commitBtn = document.createElement('button');
        commitBtn.type = 'button';
        commitBtn.className = 'btn';
        commitBtn.textContent = 'Commit Import';
        commitBtn.addEventListener('click', async () => {
          try {
            const res = await portalFetch(`/sessions/${encodeURIComponent(s.id)}/commit`, {
              method: 'POST',
              body: JSON.stringify({ idempotencyKey: `portal-${s.id}-${Date.now()}` }),
            });
            showBanner(`Import committed! Receipt ${res.commitId} (${res.committedRowCount} rows).`);
            await loadOverview();
          } catch (err) {
            showBanner(`Commit blocked: ${err.message}`);
          }
        });
        actTd.appendChild(commitBtn);
      }
      tr.appendChild(actTd);
      sBody.appendChild(tr);
    }

    const cBody = byId('portal-commits-body');
    clearEl(cBody);
    for (const c of ov.commits || []) {
      const tr = document.createElement('tr');
      tr.appendChild(cell(c.id));
      tr.appendChild(cell(c.blueprintKey));
      tr.appendChild(cell(c.status));
      tr.appendChild(cell(`${c.committedRowCount} rows`));
      tr.appendChild(cell(c.certificate ? `${c.certificate.token.slice(0, 36)}...` : '—'));
      cBody.appendChild(tr);
    }
  }

  async function loadOverview() {
    state.overview = await portalFetch('/overview');
    renderWorkspace();
  }

  byId('portal-unlock-btn').addEventListener('click', async () => {
    try {
      const pin = byId('portal-pin-entry').value.trim();
      const res = await portalFetch('/unlock', {
        method: 'POST',
        body: JSON.stringify({ pin }),
      });
      state.token = res.token;
      showBanner(`Unlocked portal for ${res.customerName}.`);
      await loadOverview();
    } catch (err) {
      showBanner(`Unlock failed: ${err.message}`);
    }
  });

  byId('portal-upload-btn').addEventListener('click', async () => {
    try {
      const res = await portalFetch('/upload', {
        method: 'POST',
        body: JSON.stringify({
          blueprintKey: byId('portal-bp-select').value,
          sourceFilename: byId('portal-filename').value.trim() || 'upload.csv',
          content: byId('portal-csv-input').value,
        }),
      });
      showBanner(`Uploaded session ${res.session.id}: ${res.session.validCount} valid, ${res.session.quarantineCount} quarantined.`);
      await loadOverview();
    } catch (err) {
      showBanner(`Upload failed: ${err.message}`);
    }
  });

  initMeta();
})();
