(function () {
  'use strict';

  const state = {
    apiKey: window.localStorage.getItem('importforge_api_key') || '',
    activeView: 'overview',
    overview: null,
    blueprints: [],
    sessions: [],
    commits: [],
    waivers: [],
    vault: [],
    portals: [],
    webhooks: [],
    audit: null,
  };

  function byId(id) {
    return document.getElementById(id);
  }

  function clearEl(el) {
    while (el && el.firstChild) el.removeChild(el.firstChild);
  }

  function createCell(text) {
    const td = document.createElement('td');
    td.textContent = text === null || text === undefined ? '' : String(text);
    return td;
  }

  function createBadge(text, variant) {
    const span = document.createElement('span');
    span.className = `badge badge-${variant}`;
    span.textContent = text;
    return span;
  }

  function showBanner(msg) {
    const banner = byId('status-banner');
    banner.textContent = msg;
    banner.classList.remove('hidden');
  }

  async function apiFetch(url, options = {}) {
    const headers = { ...(options.headers || {}) };
    if (state.apiKey) headers.Authorization = `Bearer ${state.apiKey}`;
    if (options.body && !headers['Content-Type']) headers['Content-Type'] = 'application/json';
    const res = await fetch(url, { ...options, headers });
    const text = await res.text();
    let json = null;
    try {
      json = JSON.parse(text);
    } catch {
      json = null;
    }
    if (!res.ok) {
      throw new Error((json && (json.error || json.code)) || `HTTP ${res.status}`);
    }
    return { status: res.status, text, json };
  }

  function switchView(viewName) {
    state.activeView = viewName;
    const titles = {
      overview: 'Overview & Reliability Radar',
      blueprints: 'Import Blueprints & Static Linter',
      sessions: 'Upload & Fuzzy Column Auto-Mapper',
      quarantine: 'Quarantine Row Repair Studio',
      commits: 'Certified Commits & 1-Click Rollbacks',
      governance: 'Dual-Control Waivers & Staging PII Vault',
      security: 'Customer Portals, Webhooks & Audit Chain',
    };
    byId('view-title').textContent = titles[viewName] || 'ImportForge';
    document.querySelectorAll('.nav-btn').forEach((btn) => {
      btn.classList.toggle('active', btn.getAttribute('data-view') === viewName);
    });
    document.querySelectorAll('.view-section').forEach((sec) => {
      sec.classList.toggle('hidden', sec.id !== `view-${viewName}`);
    });
  }

  function renderOverview() {
    const grid = byId('overview-kpis');
    clearEl(grid);
    if (!state.overview) return;
    const p = state.overview.posture || {};
    const kpis = [
      { label: 'Posture Score', value: `${p.postureScore ?? 100}/100 (${p.grade || 'A'})` },
      { label: 'Active Blueprints', value: String(p.blueprintCount ?? 0) },
      { label: 'Committed Rows', value: String(p.totalCommittedRows ?? 0) },
      { label: 'Quarantined Rows', value: String(p.totalQuarantinedRows ?? 0) },
      { label: 'Atomic Rollbacks', value: String(p.rollbackCount ?? 0) },
      { label: 'Workspace Status', value: p.workspaceFrozen ? 'FROZEN' : 'ACTIVE' },
    ];
    for (const k of kpis) {
      const card = document.createElement('div');
      card.className = 'card';
      const val = document.createElement('div');
      val.className = 'kpi-val';
      val.textContent = k.value;
      const lbl = document.createElement('div');
      lbl.className = 'kpi-label';
      lbl.textContent = k.label;
      card.appendChild(val);
      card.appendChild(lbl);
      grid.appendChild(card);
    }

    const tbody = byId('overview-commits-body');
    clearEl(tbody);
    for (const c of state.overview.recentCommits || []) {
      const tr = document.createElement('tr');
      tr.appendChild(createCell(c.id));
      tr.appendChild(createCell(c.blueprintKey));
      tr.appendChild(createCell(c.customerName));
      const statusTd = document.createElement('td');
      statusTd.appendChild(createBadge(c.status, c.status === 'committed' ? 'ok' : 'warn'));
      tr.appendChild(statusTd);
      tr.appendChild(createCell(c.committedRowCount));
      tr.appendChild(createCell(c.quarantinedRowCount));
      tbody.appendChild(tr);
    }
  }

  function renderBlueprints() {
    const tbody = byId('blueprints-body');
    const select = byId('upload-blueprint-select');
    clearEl(tbody);
    clearEl(select);
    for (const bp of state.blueprints) {
      const opt = document.createElement('option');
      opt.value = bp.blueprintKey;
      opt.textContent = `${bp.name} (${bp.blueprintKey})`;
      select.appendChild(opt);

      const tr = document.createElement('tr');
      tr.appendChild(createCell(bp.blueprintKey));
      tr.appendChild(createCell(bp.name));
      tr.appendChild(createCell(bp.domain));
      tr.appendChild(createCell(`v${bp.version}`));
      tr.appendChild(createCell(bp.columns.length));
      tr.appendChild(createCell(`${bp.maxErrorRatePct}%`));
      const stTd = document.createElement('td');
      stTd.appendChild(createBadge(bp.frozen ? 'FROZEN' : 'ACTIVE', bp.frozen ? 'err' : 'ok'));
      tr.appendChild(stTd);

      const actTd = document.createElement('td');
      const freezeBtn = document.createElement('button');
      freezeBtn.type = 'button';
      freezeBtn.className = 'btn btn-secondary';
      freezeBtn.textContent = bp.frozen ? 'Unfreeze' : 'Freeze';
      freezeBtn.addEventListener('click', async () => {
        try {
          await apiFetch(`/api/blueprints/${encodeURIComponent(bp.blueprintKey)}/freeze`, {
            method: 'POST',
            body: JSON.stringify({ frozen: !bp.frozen, reason: 'Studio toggle' }),
          });
          showBanner(`Blueprint ${bp.blueprintKey} freeze updated.`);
          await loadAll();
        } catch (err) {
          showBanner(`Error: ${err.message}`);
        }
      });
      actTd.appendChild(freezeBtn);
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    }
  }

  function renderSessions() {
    const tbody = byId('sessions-body');
    const qSelect = byId('quarantine-session-select');
    clearEl(tbody);
    clearEl(qSelect);

    for (const s of state.sessions) {
      const opt = document.createElement('option');
      opt.value = s.id;
      opt.textContent = `${s.id} — ${s.blueprintKey} (${s.quarantineCount} quarantined)`;
      qSelect.appendChild(opt);

      const tr = document.createElement('tr');
      tr.appendChild(createCell(s.id));
      tr.appendChild(createCell(s.blueprintKey));
      tr.appendChild(createCell(s.customerName));
      const stTd = document.createElement('td');
      stTd.appendChild(createBadge(s.status, s.status === 'committed' ? 'ok' : (s.quarantineCount > 0 ? 'warn' : 'info')));
      tr.appendChild(stTd);
      tr.appendChild(createCell(`${s.validCount} / ${s.totalRows}`));
      tr.appendChild(createCell(s.quarantineCount));

      const actTd = document.createElement('td');
      const wrap = document.createElement('div');
      wrap.className = 'row-actions';
      if (s.status === 'validated') {
        const commitBtn = document.createElement('button');
        commitBtn.type = 'button';
        commitBtn.className = 'btn';
        commitBtn.textContent = 'Commit';
        commitBtn.addEventListener('click', async () => {
          try {
            const res = await apiFetch(`/api/sessions/${encodeURIComponent(s.id)}/commit`, {
              method: 'POST',
              body: JSON.stringify({ idempotencyKey: `ui-${s.id}-${Date.now()}` }),
            });
            showBanner(`Committed ${res.json.commit.id} (${res.json.commit.committedRowCount} rows, cert ${res.json.certificate.certType}).`);
            await loadAll();
          } catch (err) {
            showBanner(`Commit blocked: ${err.message}`);
          }
        });
        wrap.appendChild(commitBtn);
      }
      actTd.appendChild(wrap);
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    }
  }

  async function loadQuarantineForSession(sessionId) {
    const tbody = byId('quarantine-body');
    clearEl(tbody);
    if (!sessionId) return;
    try {
      const res = await apiFetch(`/api/sessions/${encodeURIComponent(sessionId)}`);
      const rows = res.json.quarantineRows || [];
      if (rows.length === 0) {
        const tr = document.createElement('tr');
        tr.appendChild(createCell('—'));
        tr.appendChild(createCell('No quarantined rows in this session!'));
        tr.appendChild(createCell(''));
        tr.appendChild(createCell(''));
        tr.appendChild(createCell(''));
        tbody.appendChild(tr);
        return;
      }
      for (const q of rows) {
        const tr = document.createElement('tr');
        tr.appendChild(createCell(`#${q.rowNumber}`));
        tr.appendChild(createCell(JSON.stringify(q.raw)));
        tr.appendChild(createCell(q.errors.map((e) => `${e.column}: ${e.message}`).join(' | ')));
        const inputTd = document.createElement('td');
        const input = document.createElement('input');
        input.className = 'input';
        input.type = 'text';
        input.value = JSON.stringify(q.raw);
        inputTd.appendChild(input);
        tr.appendChild(inputTd);

        const btnTd = document.createElement('td');
        const patchBtn = document.createElement('button');
        patchBtn.type = 'button';
        patchBtn.className = 'btn';
        patchBtn.textContent = 'Patch Row';
        patchBtn.addEventListener('click', async () => {
          try {
            const values = JSON.parse(input.value);
            await apiFetch(`/api/sessions/${encodeURIComponent(sessionId)}/quarantine/patch`, {
              method: 'POST',
              body: JSON.stringify({ patches: [{ rowNumber: q.rowNumber, values }] }),
            });
            showBanner(`Patched row #${q.rowNumber} and re-validated session.`);
            await loadAll();
            await loadQuarantineForSession(sessionId);
          } catch (err) {
            showBanner(`Patch failed: ${err.message}`);
          }
        });
        btnTd.appendChild(patchBtn);
        tr.appendChild(btnTd);
        tbody.appendChild(tr);
      }
    } catch (err) {
      showBanner(`Error loading quarantine: ${err.message}`);
    }
  }

  function renderCommits() {
    const tbody = byId('commits-body');
    clearEl(tbody);
    for (const c of state.commits) {
      const tr = document.createElement('tr');
      tr.appendChild(createCell(c.id));
      tr.appendChild(createCell(c.blueprintKey));
      tr.appendChild(createCell(c.customerName));
      const stTd = document.createElement('td');
      stTd.appendChild(createBadge(c.status, c.status === 'committed' ? 'ok' : 'err'));
      tr.appendChild(stTd);
      tr.appendChild(createCell(`${c.committedRowCount} valid / ${c.quarantinedRowCount} quar`));
      tr.appendChild(createCell(c.certificate?.id || '—'));

      const actTd = document.createElement('td');
      if (c.status === 'committed') {
        const rbBtn = document.createElement('button');
        rbBtn.type = 'button';
        rbBtn.className = 'btn btn-danger';
        rbBtn.textContent = '1-Click Rollback';
        rbBtn.addEventListener('click', async () => {
          try {
            const res = await apiFetch(`/api/commits/${encodeURIComponent(c.id)}/rollback`, {
              method: 'POST',
              body: JSON.stringify({ reason: 'Operator 1-click atomic rollback via Studio' }),
            });
            showBanner(`Rolled back ${c.id} (${res.json.rollback.revertedRowCount} rows reverted, cert IFRB1 issued).`);
            await loadAll();
          } catch (err) {
            showBanner(`Rollback error: ${err.message}`);
          }
        });
        actTd.appendChild(rbBtn);
      }
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    }
  }

  function renderGovernance() {
    const wBody = byId('waivers-body');
    clearEl(wBody);
    for (const w of state.waivers) {
      const tr = document.createElement('tr');
      tr.appendChild(createCell(w.id));
      tr.appendChild(createCell(w.sessionId));
      tr.appendChild(createCell(w.requestedByLabel || w.requestedBy));
      const stTd = document.createElement('td');
      stTd.appendChild(createBadge(w.status, w.status === 'approved' ? 'ok' : (w.status === 'pending' ? 'warn' : 'err')));
      tr.appendChild(stTd);
      tr.appendChild(createCell(w.expiresAt));
      const actTd = document.createElement('td');
      if (w.status === 'pending') {
        const wrap = document.createElement('div');
        wrap.className = 'row-actions';
        const appBtn = document.createElement('button');
        appBtn.type = 'button';
        appBtn.className = 'btn';
        appBtn.textContent = 'Approve';
        appBtn.addEventListener('click', async () => {
          try {
            await apiFetch(`/api/waivers/${encodeURIComponent(w.id)}/approve`, {
              method: 'POST',
              body: JSON.stringify({ notes: 'Approved in Studio' }),
            });
            showBanner(`Waiver ${w.id} approved and IFWA1 certificate sealed.`);
            await loadAll();
          } catch (err) {
            showBanner(`Waiver approval blocked: ${err.message}`);
          }
        });
        const rejBtn = document.createElement('button');
        rejBtn.type = 'button';
        rejBtn.className = 'btn btn-danger';
        rejBtn.textContent = 'Reject';
        rejBtn.addEventListener('click', async () => {
          try {
            await apiFetch(`/api/waivers/${encodeURIComponent(w.id)}/reject`, {
              method: 'POST',
              body: JSON.stringify({ notes: 'Rejected in Studio' }),
            });
            showBanner(`Waiver ${w.id} rejected.`);
            await loadAll();
          } catch (err) {
            showBanner(`Waiver reject error: ${err.message}`);
          }
        });
        wrap.appendChild(appBtn);
        wrap.appendChild(rejBtn);
        actTd.appendChild(wrap);
      }
      tr.appendChild(actTd);
      wBody.appendChild(tr);
    }

    const vBody = byId('vault-body');
    clearEl(vBody);
    for (const a of state.vault) {
      const tr = document.createElement('tr');
      tr.appendChild(createCell(a.id));
      tr.appendChild(createCell(a.blueprintKey));
      tr.appendChild(createCell(a.category));
      tr.appendChild(createCell(a.kekId));
      tr.appendChild(createCell(a.shredded ? 'SHREDDED' : 'ENCRYPTED'));
      const actTd = document.createElement('td');
      if (!a.shredded) {
        const shredBtn = document.createElement('button');
        shredBtn.type = 'button';
        shredBtn.className = 'btn btn-danger';
        shredBtn.textContent = 'GDPR Shred';
        shredBtn.addEventListener('click', async () => {
          try {
            await apiFetch(`/api/vault/artifacts/${encodeURIComponent(a.id)}/shred`, {
              method: 'POST',
              body: JSON.stringify({ reason: 'GDPR retention purge' }),
            });
            showBanner(`Shredded vault artifact ${a.id}.`);
            await loadAll();
          } catch (err) {
            showBanner(`Shred failed: ${err.message}`);
          }
        });
        actTd.appendChild(shredBtn);
      }
      tr.appendChild(actTd);
      vBody.appendChild(tr);
    }
  }

  function renderSecurity() {
    const pBody = byId('portals-body');
    clearEl(pBody);
    for (const p of state.portals) {
      const tr = document.createElement('tr');
      tr.appendChild(createCell(p.slug));
      tr.appendChild(createCell(p.customerName));
      tr.appendChild(createCell((p.allowedBlueprints || []).join(', ')));
      const linkTd = document.createElement('td');
      const a = document.createElement('a');
      a.href = `/portal/${encodeURIComponent(p.slug)}`;
      a.target = '_blank';
      a.rel = 'noopener noreferrer';
      a.textContent = `/portal/${p.slug}`;
      linkTd.appendChild(a);
      tr.appendChild(linkTd);
      pBody.appendChild(tr);
    }

    const hBody = byId('webhooks-body');
    clearEl(hBody);
    for (const w of state.webhooks) {
      const tr = document.createElement('tr');
      tr.appendChild(createCell(w.id));
      tr.appendChild(createCell(w.name));
      tr.appendChild(createCell(w.url));
      tr.appendChild(createCell((w.events || []).join(', ')));
      tr.appendChild(createCell(w.secretHint || '—'));
      hBody.appendChild(tr);
    }

    const audSum = byId('audit-integrity-summary');
    const audBody = byId('audit-body');
    clearEl(audBody);
    if (state.audit) {
      audSum.textContent = `Chain Status: ${state.audit.integrity.valid ? 'INTACT' : 'TAMPERED'} (${state.audit.integrity.totalEntries} entries)`;
      for (const e of (state.audit.entries || []).slice().reverse().slice(0, 30)) {
        const tr = document.createElement('tr');
        tr.appendChild(createCell(e.seq));
        tr.appendChild(createCell(e.action));
        tr.appendChild(createCell(e.actor));
        tr.appendChild(createCell(`${e.resourceType}:${e.resourceId || ''}`));
        tr.appendChild(createCell(e.timestamp));
        audBody.appendChild(tr);
      }
    }
  }

  async function loadAll() {
    if (!state.apiKey) {
      showBanner('Enter an ImportForge API key above (e.g. from server startup log) to connect.');
      return;
    }
    try {
      const [ov, bp, sess, cmt, wav, vlt, prt, whk, aud] = await Promise.all([
        apiFetch('/api/overview'),
        apiFetch('/api/blueprints'),
        apiFetch('/api/sessions'),
        apiFetch('/api/commits'),
        apiFetch('/api/waivers'),
        apiFetch('/api/vault/artifacts'),
        apiFetch('/api/portals'),
        apiFetch('/api/webhooks'),
        apiFetch('/api/audit'),
      ]);
      state.overview = ov.json;
      state.blueprints = bp.json.blueprints || [];
      state.sessions = sess.json.sessions || [];
      state.commits = cmt.json.commits || [];
      state.waivers = wav.json.waivers || [];
      state.vault = vlt.json.artifacts || [];
      state.portals = prt.json.portals || [];
      state.webhooks = whk.json.webhooks || [];
      state.audit = aud.json;

      renderOverview();
      renderBlueprints();
      renderSessions();
      renderCommits();
      renderGovernance();
      renderSecurity();
    } catch (err) {
      showBanner(`Connection error: ${err.message}`);
    }
  }

  function downloadBlob(text, filename, mime) {
    const blob = new Blob([text], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }

  function bindEvents() {
    document.querySelectorAll('.nav-btn').forEach((btn) => {
      btn.addEventListener('click', () => switchView(btn.getAttribute('data-view')));
    });

    byId('api-key-input').value = state.apiKey;
    byId('connect-btn').addEventListener('click', () => {
      state.apiKey = byId('api-key-input').value.trim();
      window.localStorage.setItem('importforge_api_key', state.apiKey);
      showBanner('API key updated. Loading workspace...');
      loadAll();
    });
    byId('refresh-btn').addEventListener('click', loadAll);

    byId('btn-radar-sweep').addEventListener('click', async () => {
      try {
        const res = await apiFetch('/api/radar/sweep', { method: 'POST', body: '{}' });
        showBanner(`Radar sweep complete: Posture ${res.json.posture.postureScore}/100, ${res.json.newAlerts.length} new alerts, IFPS1 sealed.`);
        await loadAll();
      } catch (err) {
        showBanner(`Radar error: ${err.message}`);
      }
    });

    byId('btn-toggle-freeze').addEventListener('click', async () => {
      try {
        const currentlyFrozen = Boolean(state.overview?.workspace?.frozen);
        await apiFetch('/api/workspace/freeze', {
          method: 'POST',
          body: JSON.stringify({ frozen: !currentlyFrozen, reason: 'Studio freeze toggle' }),
        });
        showBanner(`Workspace ${!currentlyFrozen ? 'FROZEN' : 'UNFROZEN'}.`);
        await loadAll();
      } catch (err) {
        showBanner(`Freeze error: ${err.message}`);
      }
    });

    byId('btn-export-sessions').addEventListener('click', async () => {
      try {
        const res = await apiFetch('/api/exports/sessions.csv');
        downloadBlob(res.text, 'importforge-sessions.csv', 'text/csv;charset=utf-8');
      } catch (err) {
        showBanner(`Export failed: ${err.message}`);
      }
    });

    byId('btn-export-commits').addEventListener('click', async () => {
      try {
        const res = await apiFetch('/api/exports/commits.csv');
        downloadBlob(res.text, 'importforge-commits.csv', 'text/csv;charset=utf-8');
      } catch (err) {
        showBanner(`Export failed: ${err.message}`);
      }
    });

    byId('btn-open-pack').addEventListener('click', () => {
      window.open(`/api/exports/governance-pack.html?apiKey=${encodeURIComponent(state.apiKey)}`, '_blank', 'noopener');
    });

    byId('btn-lint-bp').addEventListener('click', async () => {
      const box = byId('bp-result-box');
      try {
        const parsed = JSON.parse(byId('bp-json-input').value);
        const res = await apiFetch('/api/blueprints/lint', { method: 'POST', body: JSON.stringify(parsed) });
        box.textContent = JSON.stringify(res.json, null, 2);
        box.classList.remove('hidden');
      } catch (err) {
        box.textContent = `Error: ${err.message}`;
        box.classList.remove('hidden');
      }
    });

    byId('btn-create-bp').addEventListener('click', async () => {
      const box = byId('bp-result-box');
      try {
        const parsed = JSON.parse(byId('bp-json-input').value);
        const res = await apiFetch('/api/blueprints', { method: 'POST', body: JSON.stringify(parsed) });
        box.textContent = JSON.stringify(res.json, null, 2);
        box.classList.remove('hidden');
        showBanner(`Created blueprint ${res.json.blueprint.blueprintKey}.`);
        await loadAll();
      } catch (err) {
        box.textContent = `Error: ${err.message}`;
        box.classList.remove('hidden');
      }
    });

    byId('btn-preview-map').addEventListener('click', async () => {
      const box = byId('mapper-preview-box');
      try {
        const res = await apiFetch('/api/mapper/preview', {
          method: 'POST',
          body: JSON.stringify({
            blueprintKey: byId('upload-blueprint-select').value,
            content: byId('upload-content').value,
          }),
        });
        box.textContent = JSON.stringify(res.json, null, 2);
        box.classList.remove('hidden');
      } catch (err) {
        box.textContent = `Error: ${err.message}`;
        box.classList.remove('hidden');
      }
    });

    byId('btn-create-session').addEventListener('click', async () => {
      try {
        const res = await apiFetch('/api/sessions', {
          method: 'POST',
          body: JSON.stringify({
            blueprintKey: byId('upload-blueprint-select').value,
            customerId: byId('upload-customer-id').value.trim() || 'cust_studio',
            customerName: byId('upload-customer-name').value.trim() || 'Studio Upload',
            sourceFilename: byId('upload-filename').value.trim() || 'upload.csv',
            content: byId('upload-content').value,
          }),
        });
        showBanner(`Session ${res.json.session.id} created (${res.json.session.validCount} valid, ${res.json.session.quarantineCount} quarantined).`);
        await loadAll();
      } catch (err) {
        showBanner(`Upload failed: ${err.message}`);
      }
    });

    byId('btn-load-quarantine').addEventListener('click', () => {
      loadQuarantineForSession(byId('quarantine-session-select').value);
    });

    byId('btn-download-quarantine').addEventListener('click', async () => {
      const sid = byId('quarantine-session-select').value;
      if (!sid) return;
      try {
        const res = await apiFetch(`/api/sessions/${encodeURIComponent(sid)}/quarantine.csv`);
        downloadBlob(res.text, `${sid}-quarantine.csv`, 'text/csv;charset=utf-8');
      } catch (err) {
        showBanner(`Download failed: ${err.message}`);
      }
    });

    byId('btn-request-waiver').addEventListener('click', async () => {
      try {
        const res = await apiFetch('/api/waivers', {
          method: 'POST',
          body: JSON.stringify({
            sessionId: byId('waiver-session-id').value.trim(),
            reason: byId('waiver-reason').value.trim(),
          }),
        });
        showBanner(`Waiver ${res.json.waiver.id} requested.`);
        await loadAll();
      } catch (err) {
        showBanner(`Waiver request error: ${err.message}`);
      }
    });

    byId('btn-rotate-kek').addEventListener('click', async () => {
      try {
        const res = await apiFetch('/api/vault/rotate-kek', { method: 'POST', body: '{}' });
        showBanner(`Vault KEK rotated to ${res.json.activeKekId} (${res.json.rewrappedCount} artifacts re-wrapped).`);
        await loadAll();
      } catch (err) {
        showBanner(`KEK rotation error: ${err.message}`);
      }
    });

    byId('btn-create-portal').addEventListener('click', async () => {
      try {
        const bps = byId('portal-bps-input').value.split(',').map((s) => s.trim()).filter(Boolean);
        const res = await apiFetch('/api/portals', {
          method: 'POST',
          body: JSON.stringify({
            slug: byId('portal-slug-input').value.trim(),
            customerName: byId('portal-customer-input').value.trim(),
            pin: byId('portal-pin-input').value.trim(),
            allowedBlueprints: bps,
          }),
        });
        showBanner(`Portal /portal/${res.json.portal.slug} created.`);
        await loadAll();
      } catch (err) {
        showBanner(`Portal error: ${err.message}`);
      }
    });

    byId('btn-register-webhook').addEventListener('click', async () => {
      try {
        const res = await apiFetch('/api/webhooks', {
          method: 'POST',
          body: JSON.stringify({
            name: byId('webhook-name-input').value.trim(),
            url: byId('webhook-url-input').value.trim(),
            events: ['import.committed', 'import.rolled_back'],
          }),
        });
        showBanner(`Webhook ${res.json.webhook.id} registered.`);
        await loadAll();
      } catch (err) {
        showBanner(`Webhook error: ${err.message}`);
      }
    });

    byId('btn-rotate-signing').addEventListener('click', async () => {
      try {
        const res = await apiFetch('/api/keys/signing/rotate', { method: 'POST', body: '{}' });
        showBanner(`Ed25519 JWKS rotated to active kid ${res.json.activeKid}.`);
      } catch (err) {
        showBanner(`Rotation error: ${err.message}`);
      }
    });
  }

  bindEvents();
  if (state.apiKey) loadAll();
})();
