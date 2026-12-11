'use strict';

(function () {
  const state = {
    apiKey: '',
    workspaceFrozen: false,
  };

  function el(tag, attrs, text) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (k === 'className') node.className = v;
        else node.setAttribute(k, v);
      }
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function clearNode(node) {
    while (node && node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function showToast(msg) {
    const toast = document.getElementById('toast');
    toast.textContent = msg;
    toast.classList.add('show');
    setTimeout(() => toast.classList.remove('show'), 3200);
  }

  async function api(path, options) {
    const opts = options || {};
    const headers = Object.assign({ 'Content-Type': 'application/json' }, opts.headers || {});
    if (state.apiKey) {
      headers.Authorization = `Bearer ${state.apiKey}`;
    }
    const res = await fetch(path, {
      method: opts.method || 'GET',
      headers,
      body: opts.body ? JSON.stringify(opts.body) : undefined,
    });
    const text = await res.text();
    let data = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch (_) {
      data = { raw: text };
    }
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return data;
  }

  function badge(text, kind) {
    return el('span', { className: `badge badge-${kind || 'info'}` }, text);
  }

  function switchView(viewId) {
    document.querySelectorAll('.nav-btn').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.view === viewId);
    });
    document.querySelectorAll('.view-section').forEach((sec) => {
      sec.classList.toggle('active', sec.id === `view-${viewId}`);
    });
  }

  async function loadSummary() {
    const data = await api('/api/summary');
    state.workspaceFrozen = Boolean(data.workspaceFreeze && data.workspaceFreeze.frozen);
    const grid = document.getElementById('kpiGrid');
    clearNode(grid);
    const kpis = [
      ['Posture Score', `${data.postureScore} / 100`],
      ['Report Blueprints', data.blueprintsCount],
      ['Export Runs', data.runsCount],
      ['Active Links', data.activeLinksCount],
      ['Total Downloads', data.totalDownloads],
      ['Active Schedules', data.activeSchedulesCount],
      ['Pending Waivers', data.pendingWaiversCount],
      ['Audit Chain', data.auditChainValid ? 'INTACT' : 'BROKEN'],
    ];
    for (const [label, val] of kpis) {
      const card = el('div', { className: 'kpi-card' });
      card.appendChild(el('div', { className: 'kpi-label' }, label));
      card.appendChild(el('div', { className: 'kpi-value' }, val));
      grid.appendChild(card);
    }

    const alertsRes = await api('/api/radar/alerts');
    const tbody = document.getElementById('alertsTbody');
    clearNode(tbody);
    for (const a of (alertsRes.alerts || []).slice(-15).reverse()) {
      const tr = el('tr');
      const tdSev = el('td');
      tdSev.appendChild(badge(a.severity, a.severity === 'high' ? 'danger' : 'warn'));
      tr.appendChild(tdSev);
      tr.appendChild(el('td', null, a.title));
      tr.appendChild(el('td', { className: 'mono' }, a.createdAt));
      tbody.appendChild(tr);
    }
  }

  async function loadBlueprints() {
    const data = await api('/api/blueprints');
    const tbody = document.getElementById('blueprintsTbody');
    clearNode(tbody);
    for (const b of data.blueprints || []) {
      const tr = el('tr');
      tr.appendChild(el('td', { className: 'mono' }, b.id));
      tr.appendChild(el('td', null, b.name));
      tr.appendChild(el('td', null, `v${b.version}`));
      tr.appendChild(el('td', { className: 'mono' }, b.datasetKey));
      tr.appendChild(el('td', null, b.piiColumnCount));
      tr.appendChild(el('td', null, (b.allowedFormats || []).join(', ')));
      tr.appendChild(el('td', null, b.maxRows));
      tbody.appendChild(tr);
    }
  }

  async function loadExports() {
    const [runsRes, linksRes] = await Promise.all([api('/api/exports/runs'), api('/api/downloads')]);
    const runsTbody = document.getElementById('runsTbody');
    clearNode(runsTbody);
    for (const r of (runsRes.runs || []).slice(-25).reverse()) {
      const tr = el('tr');
      tr.appendChild(el('td', { className: 'mono' }, r.exportNumber));
      tr.appendChild(el('td', null, r.blueprintName));
      tr.appendChild(el('td', { className: 'mono' }, r.tenantId));
      tr.appendChild(el('td', null, r.format.toUpperCase()));
      tr.appendChild(el('td', null, r.rowCount));
      tr.appendChild(el('td', null, r.unmaskedPii ? 'Waiver Unmasked' : `${r.redactedFieldCount || 0} fields masked`));
      tr.appendChild(el('td', { className: 'mono' }, r.certificate ? r.certificate.certId : ''));
      runsTbody.appendChild(tr);
    }

    const linksTbody = document.getElementById('linksTbody');
    clearNode(linksTbody);
    for (const l of (linksRes.downloadLinks || []).slice(-25).reverse()) {
      const tr = el('tr');
      tr.appendChild(el('td', { className: 'mono' }, l.id));
      tr.appendChild(el('td', { className: 'mono' }, l.exportNumber));
      tr.appendChild(el('td', { className: 'mono' }, l.tenantId));
      const tdStatus = el('td');
      tdStatus.appendChild(badge(l.status, l.status === 'active' ? 'ok' : 'danger'));
      tr.appendChild(tdStatus);
      tr.appendChild(el('td', null, `${l.downloadCount}/${l.maxDownloads}`));
      tr.appendChild(el('td', { className: 'mono' }, l.watermarkTag));
      tr.appendChild(el('td', { className: 'mono' }, l.expiresAt));
      const tdAct = el('td');
      if (l.status === 'active') {
        const revBtn = el('button', { className: 'btn btn-danger', type: 'button' }, 'Revoke');
        revBtn.addEventListener('click', async () => {
          try {
            await api(`/api/downloads/${l.id}/revoke`, { method: 'POST', body: { reason: 'Revoked from studio' } });
            showToast(`Revoked link ${l.id}`);
            await loadExports();
          } catch (err) {
            showToast(err.message);
          }
        });
        tdAct.appendChild(revBtn);
      }
      tr.appendChild(tdAct);
      linksTbody.appendChild(tr);
    }
  }

  async function loadSchedules() {
    const data = await api('/api/schedules');
    const tbody = document.getElementById('schedulesTbody');
    clearNode(tbody);
    for (const s of data.schedules || []) {
      const tr = el('tr');
      tr.appendChild(el('td', { className: 'mono' }, s.id));
      tr.appendChild(el('td', null, s.name));
      tr.appendChild(el('td', { className: 'mono' }, s.tenantId));
      tr.appendChild(el('td', null, s.cadence));
      const tdStatus = el('td');
      tdStatus.appendChild(badge(s.paused ? 'paused' : s.lastStatus, s.paused ? 'warn' : 'ok'));
      tr.appendChild(tdStatus);
      tr.appendChild(el('td', null, s.runCount));
      tr.appendChild(el('td', { className: 'mono' }, s.nextRunAt));
      const tdAct = el('td');
      const btn = el('button', { className: 'btn btn-secondary', type: 'button' }, s.paused ? 'Resume' : 'Pause');
      btn.addEventListener('click', async () => {
        try {
          await api(`/api/schedules/${s.id}/pause`, { method: 'POST', body: { paused: !s.paused } });
          showToast(s.paused ? 'Schedule resumed' : 'Schedule paused');
          await loadSchedules();
        } catch (err) {
          showToast(err.message);
        }
      });
      tdAct.appendChild(btn);
      tr.appendChild(tdAct);
      tbody.appendChild(tr);
    }
  }

  async function loadWaivers() {
    const data = await api('/api/waivers');
    const tbody = document.getElementById('waiversTbody');
    clearNode(tbody);
    for (const w of (data.waivers || []).slice().reverse()) {
      const tr = el('tr');
      tr.appendChild(el('td', { className: 'mono' }, w.id));
      tr.appendChild(el('td', { className: 'mono' }, w.blueprintId));
      tr.appendChild(el('td', { className: 'mono' }, w.tenantId));
      tr.appendChild(el('td', null, w.kind));
      const tdSt = el('td');
      tdSt.appendChild(badge(w.status, w.status === 'approved' ? 'ok' : w.status === 'pending' ? 'warn' : 'danger'));
      tr.appendChild(tdSt);
      tr.appendChild(el('td', null, w.requestedBy));
      tr.appendChild(el('td', { className: 'mono' }, w.expiresAt));
      const tdAct = el('td');
      if (w.status === 'pending') {
        const appBtn = el('button', { className: 'btn', type: 'button' }, 'Approve');
        appBtn.addEventListener('click', async () => {
          try {
            await api(`/api/waivers/${w.id}/decide`, { method: 'POST', body: { decision: 'approve', notes: 'Approved in studio' } });
            showToast(`Waiver ${w.id} approved`);
            await loadWaivers();
          } catch (err) {
            showToast(err.message);
          }
        });
        tdAct.appendChild(appBtn);
      }
      tr.appendChild(tdAct);
      tbody.appendChild(tr);
    }
  }

  async function loadVaultAndPortals() {
    const [vaultRes, portalsRes] = await Promise.all([api('/api/vault'), api('/api/portals')]);
    const pTbody = document.getElementById('portalsTbody');
    clearNode(pTbody);
    for (const p of portalsRes.portals || []) {
      const tr = el('tr');
      tr.appendChild(el('td', { className: 'mono' }, p.slug));
      tr.appendChild(el('td', { className: 'mono' }, p.tenantId));
      tr.appendChild(el('td', null, p.title));
      tr.appendChild(el('td', null, p.allowSelfServeExport ? 'Enabled' : 'Disabled'));
      const tdLink = el('td');
      tdLink.appendChild(el('a', { href: `/portal/${p.slug}`, target: '_blank', rel: 'noopener' }, `/portal/${p.slug}`));
      tr.appendChild(tdLink);
      pTbody.appendChild(tr);
    }

    const vTbody = document.getElementById('vaultTbody');
    clearNode(vTbody);
    for (const a of (vaultRes.artifacts || []).slice(-25).reverse()) {
      const tr = el('tr');
      tr.appendChild(el('td', { className: 'mono' }, a.id));
      tr.appendChild(el('td', null, a.title));
      tr.appendChild(el('td', null, a.kind));
      tr.appendChild(el('td', { className: 'mono' }, a.tenantId));
      tr.appendChild(el('td', { className: 'mono' }, a.kekVersion));
      tr.appendChild(el('td', null, `${a.sizeBytes} B`));
      const tdSt = el('td');
      tdSt.appendChild(badge(a.shredded ? 'shredded' : 'encrypted', a.shredded ? 'danger' : 'ok'));
      tr.appendChild(tdSt);
      vTbody.appendChild(tr);
    }
  }

  async function loadGovernance() {
    const [whRes, auditRes] = await Promise.all([api('/api/webhooks'), api('/api/audit')]);
    const whTbody = document.getElementById('webhooksTbody');
    clearNode(whTbody);
    for (const w of whRes.webhooks || []) {
      const tr = el('tr');
      tr.appendChild(el('td', { className: 'mono' }, w.id));
      tr.appendChild(el('td', null, w.name));
      tr.appendChild(el('td', { className: 'mono' }, w.url));
      tr.appendChild(el('td', null, w.format));
      tr.appendChild(el('td', { className: 'mono' }, w.createdAt));
      whTbody.appendChild(tr);
    }

    try {
      const keysRes = await api('/api/keys');
      const kTbody = document.getElementById('keysTbody');
      clearNode(kTbody);
      for (const k of keysRes.keys || []) {
        const tr = el('tr');
        tr.appendChild(el('td', { className: 'mono' }, k.keyPrefix));
        tr.appendChild(el('td', null, k.name));
        tr.appendChild(el('td', null, k.role));
        tr.appendChild(el('td', { className: 'mono' }, k.tenantScope || 'all'));
        const tdSt = el('td');
        tdSt.appendChild(badge(k.revoked ? 'revoked' : 'active', k.revoked ? 'danger' : 'ok'));
        tr.appendChild(tdSt);
        kTbody.appendChild(tr);
      }
    } catch (_) {
      // Non-admin role cannot list keys
    }

    const aTbody = document.getElementById('auditTbody');
    clearNode(aTbody);
    for (const entry of (auditRes.entries || []).slice(0, 30)) {
      const tr = el('tr');
      tr.appendChild(el('td', null, entry.seq));
      tr.appendChild(el('td', { className: 'mono' }, entry.timestamp));
      tr.appendChild(el('td', { className: 'mono' }, entry.action));
      tr.appendChild(el('td', null, entry.actor));
      tr.appendChild(el('td', { className: 'mono' }, `${entry.resourceType}:${entry.resourceId}`));
      tr.appendChild(el('td', { className: 'mono' }, String(entry.hash || '').slice(0, 14)));
      aTbody.appendChild(tr);
    }
  }

  async function refreshAll() {
    if (!state.apiKey) return;
    try {
      await Promise.all([
        loadSummary(),
        loadBlueprints(),
        loadExports(),
        loadSchedules(),
        loadWaivers(),
        loadVaultAndPortals(),
        loadGovernance(),
      ]);
      showToast('Workspace synchronized');
    } catch (err) {
      showToast(err.message);
    }
  }

  function downloadAuthorized(path) {
    if (!state.apiKey) return showToast('Connect with API key first');
    window.open(`${path}?apiKey=${encodeURIComponent(state.apiKey)}`, '_blank', 'noopener');
  }

  document.querySelectorAll('.nav-btn').forEach((btn) => {
    btn.addEventListener('click', () => switchView(btn.dataset.view));
  });

  document.getElementById('connectBtn').addEventListener('click', () => {
    state.apiKey = document.getElementById('apiKeyInput').value.trim();
    refreshAll();
  });

  document.getElementById('refreshAllBtn').addEventListener('click', refreshAll);

  document.getElementById('runRadarBtn').addEventListener('click', async () => {
    try {
      const res = await api('/api/radar/sweep', { method: 'POST', body: {} });
      document.getElementById('radarOutput').textContent = JSON.stringify(res, null, 2);
      await loadSummary();
      showToast(`Radar sweep complete — Score ${res.postureScore}/100`);
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('toggleFreezeBtn').addEventListener('click', async () => {
    try {
      const next = !state.workspaceFrozen;
      await api('/api/freeze/workspace', { method: 'POST', body: { frozen: next, reason: next ? 'Studio freeze' : 'Resumed' } });
      await loadSummary();
      showToast(next ? 'Workspace exports frozen' : 'Workspace unfrozen');
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('rotateSigningKeyBtn').addEventListener('click', async () => {
    try {
      const res = await api('/api/signing-keys/rotate', { method: 'POST', body: {} });
      showToast(`Rotated JWKS key to ${res.activeKid}`);
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('rotateVaultKeyBtn').addEventListener('click', async () => {
    try {
      const res = await api('/api/vault/rotate-key', { method: 'POST', body: {} });
      showToast(`Rotated Vault KEK to ${res.activeVersion} (${res.rewrappedCount} re-wrapped)`);
      await loadVaultAndPortals();
    } catch (err) {
      showToast(err.message);
    }
  });

  function readBlueprintForm() {
    return {
      name: document.getElementById('bpName').value.trim(),
      datasetKey: document.getElementById('bpDataset').value.trim(),
      maxRows: Number(document.getElementById('bpMaxRows').value) || 5000,
      branding: { companyName: document.getElementById('bpBrand').value.trim() },
      columns: JSON.parse(document.getElementById('bpColumnsJson').value),
    };
  }

  document.getElementById('lintBlueprintBtn').addEventListener('click', async () => {
    try {
      const res = await api('/api/blueprints/lint', { method: 'POST', body: readBlueprintForm() });
      document.getElementById('lintOutput').textContent = JSON.stringify(res, null, 2);
      showToast('Blueprint lint passed');
    } catch (err) {
      document.getElementById('lintOutput').textContent = err.message;
      showToast(err.message);
    }
  });

  document.getElementById('createBlueprintBtn').addEventListener('click', async () => {
    try {
      await api('/api/blueprints', { method: 'POST', body: readBlueprintForm() });
      showToast('Blueprint created');
      await loadBlueprints();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('runExportBtn').addEventListener('click', async () => {
    try {
      const res = await api('/api/exports/run', {
        method: 'POST',
        body: {
          blueprintId: document.getElementById('runBlueprintId').value.trim(),
          tenantId: document.getElementById('runTenantId').value.trim(),
          format: document.getElementById('runFormat').value,
          recipientEmail: document.getElementById('runRecipient').value.trim(),
        },
      });
      showToast(`Export ${res.run.exportNumber} completed`);
      await loadExports();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('createScheduleBtn').addEventListener('click', async () => {
    try {
      await api('/api/schedules', {
        method: 'POST',
        body: {
          name: document.getElementById('schName').value.trim(),
          blueprintId: document.getElementById('schBlueprintId').value.trim(),
          tenantId: document.getElementById('schTenantId').value.trim(),
          cadence: document.getElementById('schCadence').value,
        },
      });
      showToast('Schedule created');
      await loadSchedules();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('tickSchedulesBtn').addEventListener('click', async () => {
    try {
      const res = await api('/api/schedules/tick', { method: 'POST', body: {} });
      showToast(`Tick complete: ${res.executedCount} executed`);
      await Promise.all([loadSchedules(), loadExports()]);
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('requestWaiverBtn').addEventListener('click', async () => {
    try {
      await api('/api/waivers', {
        method: 'POST',
        body: {
          blueprintId: document.getElementById('wvrBlueprintId').value.trim(),
          tenantId: document.getElementById('wvrTenantId').value.trim(),
          kind: document.getElementById('wvrKind').value,
          reason: document.getElementById('wvrReason').value.trim(),
        },
      });
      showToast('Waiver requested');
      await loadWaivers();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('evaluateGateBtn').addEventListener('click', async () => {
    try {
      const res = await api('/api/gate/evaluate', {
        method: 'POST',
        body: {
          blueprintId: document.getElementById('wvrBlueprintId').value.trim(),
          tenantId: document.getElementById('wvrTenantId').value.trim(),
          unmaskedPii: document.getElementById('wvrKind').value === 'unmasked_pii',
        },
      });
      document.getElementById('gateOutput').textContent = JSON.stringify(res, null, 2);
      showToast(`Gate decision: ${res.decision}`);
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('createPortalBtn').addEventListener('click', async () => {
    try {
      await api('/api/portals', {
        method: 'POST',
        body: {
          slug: document.getElementById('prtSlug').value.trim(),
          tenantId: document.getElementById('prtTenant').value.trim(),
          title: document.getElementById('prtTitle').value.trim(),
          pin: document.getElementById('prtPin').value,
        },
      });
      showToast('Customer portal provisioned');
      await loadVaultAndPortals();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('registerWebhookBtn').addEventListener('click', async () => {
    try {
      await api('/api/webhooks', {
        method: 'POST',
        body: {
          name: document.getElementById('whName').value.trim(),
          url: document.getElementById('whUrl').value.trim(),
          format: document.getElementById('whFormat').value,
        },
      });
      showToast('Webhook registered');
      await loadGovernance();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('createKeyBtn').addEventListener('click', async () => {
    try {
      const res = await api('/api/keys', {
        method: 'POST',
        body: {
          name: document.getElementById('keyName').value.trim(),
          role: document.getElementById('keyRole').value,
          tenantScope: document.getElementById('keyTenant').value.trim() || null,
        },
      });
      document.getElementById('newKeyOutput').textContent = `Issued Key (copy once): ${res.key.rawKey}`;
      showToast('API key issued');
      await loadGovernance();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('dlRunsCsvBtn').addEventListener('click', () => downloadAuthorized('/api/exports/runs.csv'));
  document.getElementById('dlLinksCsvBtn').addEventListener('click', () => downloadAuthorized('/api/exports/links.csv'));
  document.getElementById('dlAuditCsvBtn').addEventListener('click', () => downloadAuthorized('/api/exports/audit.csv'));
  document.getElementById('dlGovHtmlBtn').addEventListener('click', () => downloadAuthorized('/api/exports/governance-pack.html'));
  document.getElementById('dlForensicBtn').addEventListener('click', () => downloadAuthorized('/api/exports/forensic-bundle.json'));
})();
