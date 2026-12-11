'use strict';

(() => {
  const state = {
    apiKey: '',
    frozen: false,
    sse: null,
  };

  const el = (id) => document.getElementById(id);

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function makeEl(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function showToast(message, isError = false) {
    const banner = el('toastBanner');
    banner.textContent = message;
    banner.className = isError ? 'toast error' : 'toast';
    setTimeout(() => {
      banner.className = 'toast hidden';
    }, 4500);
  }

  async function api(method, endpoint, body = null) {
    const headers = {};
    if (state.apiKey) headers['x-api-key'] = state.apiKey;
    if (body !== null) headers['content-type'] = 'application/json';
    const res = await fetch(endpoint, {
      method,
      headers,
      body: body !== null ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let data = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch {
      data = { raw: text };
    }
    if (!res.ok) {
      const err = new Error(data.message || `HTTP ${res.status}`);
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  function statusClass(status) {
    const s = String(status || '').toUpperCase();
    if (s === 'PASS' || s === 'APPROVED' || s === 'RESOLVED' || s === 'ALLOW') return 'status-pill ok';
    if (s === 'WARN' || s === 'WAIVED' || s === 'PENDING_APPROVAL' || s === 'ACKNOWLEDGED') return 'status-pill warn';
    if (s === 'FAIL' || s === 'OPEN' || s === 'BLOCK') return 'status-pill fail';
    return 'status-pill muted';
  }

  function switchView(viewName) {
    document.querySelectorAll('.nav-btn').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.view === viewName);
    });
    document.querySelectorAll('.view').forEach((sec) => {
      sec.classList.toggle('active', sec.id === `view-${viewName}`);
    });
  }

  function renderKpis(summary) {
    const grid = el('kpiGrid');
    clearNode(grid);
    const items = [
      ['Data Contracts', summary.totalContracts],
      ['Avg Health Score', `${summary.avgHealthScore}%`],
      ['Healthy Datasets', `${summary.healthyCount}/${summary.totalContracts}`],
      ['Open Incidents', summary.openIncidents],
      ['Active Waivers', summary.activeWaivers],
      ['Protected ARR', `$${Math.round((summary.totalProtectedArrCents || 0) / 100).toLocaleString('en-US')}`],
    ];
    for (const [label, value] of items) {
      const card = makeEl('div', 'kpi-card');
      card.appendChild(makeEl('div', 'kpi-label', label));
      card.appendChild(makeEl('div', 'kpi-value', value));
      grid.appendChild(card);
    }
    state.frozen = Boolean(summary.frozen);
    el('workspaceTitle').textContent = summary.workspaceName || 'DataForge Workspace';
    el('toggleFreezeBtn').textContent = state.frozen ? 'Unfreeze Workspace' : 'Emergency Freeze';
  }

  function renderContracts(contracts) {
    const tbody = el('overviewContractsBody');
    clearNode(tbody);
    for (const c of contracts) {
      const tr = document.createElement('tr');
      tr.appendChild(makeEl('td', '', c.datasetKey));
      tr.appendChild(makeEl('td', '', c.domain));
      tr.appendChild(makeEl('td', '', c.tier.toUpperCase()));
      tr.appendChild(makeEl('td', '', `v${c.version}`));
      tr.appendChild(makeEl('td', '', `${c.freshnessSlaMinutes}m`));
      const tdHealth = document.createElement('td');
      tdHealth.appendChild(makeEl('span', statusClass(c.latestHealth?.status), `${c.latestHealth?.status || 'UNKNOWN'} (${c.latestHealth?.healthScore ?? 100}%)`));
      tr.appendChild(tdHealth);
      tr.appendChild(makeEl('td', '', c.latestHealth?.psiScore ?? '-'));
      tbody.appendChild(tr);
    }
  }

  function renderAlerts(alerts) {
    const list = el('radarAlertsList');
    clearNode(list);
    if (!alerts.length) {
      list.appendChild(makeEl('div', 'stack-meta', 'No active radar alerts.'));
      return;
    }
    for (const a of alerts.slice(0, 12)) {
      const row = makeEl('div', 'stack-item');
      const left = makeEl('div');
      left.appendChild(makeEl('div', '', a.message));
      left.appendChild(makeEl('div', 'stack-meta', `${a.datasetKey} · ${a.category} · ${a.createdAt}`));
      row.appendChild(left);
      row.appendChild(makeEl('span', statusClass(a.severity === 'critical' ? 'FAIL' : 'WARN'), a.severity.toUpperCase()));
      list.appendChild(row);
    }
  }

  function renderRuns(runs) {
    const tbody = el('runsTableBody');
    clearNode(tbody);
    for (const r of runs.slice(0, 25)) {
      const tr = document.createElement('tr');
      tr.appendChild(makeEl('td', '', r.id));
      tr.appendChild(makeEl('td', '', r.datasetKey));
      const tdSt = document.createElement('td');
      tdSt.appendChild(makeEl('span', statusClass(r.status), r.status));
      tr.appendChild(tdSt);
      tr.appendChild(makeEl('td', '', `${r.healthScore}%`));
      tr.appendChild(makeEl('td', '', r.rowCount ?? '-'));
      tr.appendChild(makeEl('td', '', r.freshnessLagMinutes !== null ? `${r.freshnessLagMinutes}m` : '-'));
      tr.appendChild(makeEl('td', '', r.psiScore ?? '-'));
      tr.appendChild(makeEl('td', '', r.certificate?.certId || '-'));
      tbody.appendChild(tr);
    }
  }

  function renderLineage(edges) {
    const tbody = el('lineageTableBody');
    clearNode(tbody);
    for (const e of edges) {
      const tr = document.createElement('tr');
      tr.appendChild(makeEl('td', '', e.upstreamDatasetKey));
      tr.appendChild(makeEl('td', '', `${e.downstreamName} (${e.downstreamDatasetKey})`));
      tr.appendChild(makeEl('td', '', e.downstreamType));
      tr.appendChild(makeEl('td', '', e.criticality));
      tr.appendChild(makeEl('td', '', `$${Math.round((e.customerImpactArrCents || 0) / 100).toLocaleString('en-US')}`));
      tbody.appendChild(tr);
    }
  }

  function renderIncidents(incidents) {
    const list = el('incidentsList');
    clearNode(list);
    if (!incidents.length) {
      list.appendChild(makeEl('div', 'stack-meta', 'No quality incidents open.'));
      return;
    }
    for (const inc of incidents.slice(0, 20)) {
      const row = makeEl('div', 'stack-item');
      const left = makeEl('div');
      left.appendChild(makeEl('div', '', inc.title));
      left.appendChild(makeEl('div', 'stack-meta', `${inc.id} · ${inc.severity} · ${inc.status} · ARR $${Math.round((inc.blastRadiusSnapshot?.totalCustomerImpactArrCents || 0) / 100).toLocaleString('en-US')}`));
      row.appendChild(left);
      if (inc.status !== 'resolved') {
        const btn = makeEl('button', 'btn btn-secondary', 'Resolve');
        btn.type = 'button';
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/incidents/${encodeURIComponent(inc.id)}/resolve`, { note: 'Resolved via Studio' });
            showToast(`Incident ${inc.id} resolved`);
            await refreshAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        row.appendChild(btn);
      } else {
        row.appendChild(makeEl('span', statusClass('RESOLVED'), 'RESOLVED'));
      }
      list.appendChild(row);
    }
  }

  function renderWaivers(waivers) {
    const list = el('waiversList');
    clearNode(list);
    for (const w of waivers.slice(0, 15)) {
      const row = makeEl('div', 'stack-item');
      const left = makeEl('div');
      left.appendChild(makeEl('div', '', `${w.datasetKey} · ${w.waiverType} (${w.ticketRef})`));
      left.appendChild(makeEl('div', 'stack-meta', `${w.id} · by ${w.requestedBy} · exp ${w.expiresAt}`));
      row.appendChild(left);
      const actions = makeEl('div', 'btn-row');
      actions.appendChild(makeEl('span', statusClass(w.status), w.status));
      if (w.status === 'pending_approval') {
        const approveBtn = makeEl('button', 'btn btn-secondary', 'Approve');
        approveBtn.type = 'button';
        approveBtn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/waivers/${encodeURIComponent(w.id)}/approve`, { note: 'Approved via Studio' });
            showToast(`Waiver ${w.id} approved & sealed DFWA1`);
            await refreshAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        actions.appendChild(approveBtn);
      }
      if (w.status === 'approved') {
        const revBtn = makeEl('button', 'btn btn-danger', 'Revoke');
        revBtn.type = 'button';
        revBtn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/waivers/${encodeURIComponent(w.id)}/revoke`, { reason: 'Revoked via Studio' });
            showToast(`Waiver ${w.id} revoked`);
            await refreshAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        actions.appendChild(revBtn);
      }
      row.appendChild(actions);
      list.appendChild(row);
    }
  }

  function renderVault(artifacts) {
    const list = el('vaultList');
    clearNode(list);
    for (const a of artifacts.slice(0, 15)) {
      const row = makeEl('div', 'stack-item');
      const left = makeEl('div');
      left.appendChild(makeEl('div', '', `${a.title} (${a.datasetKey})`));
      left.appendChild(makeEl('div', 'stack-meta', `${a.id} · KEK ${a.kekId} · ${a.byteLength}B · SHA ${a.plaintextSha256.slice(0, 12)}…`));
      row.appendChild(left);
      row.appendChild(makeEl('span', 'status-pill ok', a.classification));
      list.appendChild(row);
    }
  }

  function renderPortals(portals) {
    const list = el('portalsList');
    clearNode(list);
    for (const p of portals) {
      const row = makeEl('div', 'stack-item');
      const left = makeEl('div');
      left.appendChild(makeEl('div', '', `${p.consumerName} (${p.portalPath})`));
      left.appendChild(makeEl('div', 'stack-meta', `Domains: ${(p.allowedDomains || []).join(', ') || 'ALL'}`));
      row.appendChild(left);
      const right = makeEl('div', 'btn-row');
      right.appendChild(makeEl('span', statusClass(p.active ? 'PASS' : 'FAIL'), p.active ? 'ACTIVE' : 'REVOKED'));
      if (p.active) {
        const rev = makeEl('button', 'btn btn-danger', 'Revoke');
        rev.type = 'button';
        rev.addEventListener('click', async () => {
          try {
            await api('POST', `/api/portals/${encodeURIComponent(p.slug)}/revoke`, {});
            showToast(`Portal ${p.slug} revoked`);
            await refreshAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        right.appendChild(rev);
      }
      row.appendChild(right);
      list.appendChild(row);
    }
  }

  function renderWebhooks(hooks) {
    const list = el('webhooksList');
    clearNode(list);
    for (const h of hooks) {
      const row = makeEl('div', 'stack-item');
      const left = makeEl('div');
      left.appendChild(makeEl('div', '', `${h.name} — ${h.url}`));
      left.appendChild(makeEl('div', 'stack-meta', `${h.id} · events: ${(h.events || []).join(', ')}`));
      row.appendChild(left);
      const rotBtn = makeEl('button', 'btn btn-secondary', 'Rotate Secret');
      rotBtn.type = 'button';
      rotBtn.addEventListener('click', async () => {
        try {
          await api('POST', `/api/webhooks/${encodeURIComponent(h.id)}/rotate-secret`, {});
          showToast(`Webhook ${h.id} secret rotated`);
        } catch (err) {
          showToast(err.message, true);
        }
      });
      row.appendChild(rotBtn);
      list.appendChild(row);
    }
  }

  function renderAudit(auditData) {
    const pill = el('auditIntegrityPill');
    const valid = Boolean(auditData.integrity?.valid);
    pill.textContent = valid ? `VERIFIED (${auditData.integrity?.totalEntries || 0})` : 'TAMPERED';
    pill.className = valid ? 'status-pill ok' : 'status-pill fail';
    const list = el('auditList');
    clearNode(list);
    for (const entry of (auditData.entries || []).slice(0, 20)) {
      const row = makeEl('div', 'stack-item');
      const left = makeEl('div');
      left.appendChild(makeEl('div', '', `#${entry.seq} ${entry.action} (${entry.resourceId || '-'})`));
      left.appendChild(makeEl('div', 'stack-meta', `${entry.actor} · ${entry.timestamp} · ${entry.entryHash.slice(0, 14)}…`));
      row.appendChild(left);
      list.appendChild(row);
    }
  }

  function connectSse() {
    if (state.sse) {
      state.sse.close();
      state.sse = null;
    }
    if (!state.apiKey) return;
    const es = new EventSource(`/api/stream?apiKey=${encodeURIComponent(state.apiKey)}`);
    es.addEventListener('connected', () => {
      el('sseIndicator').textContent = 'SSE: Live';
      el('sseIndicator').className = 'status-pill ok';
    });
    es.addEventListener('quality.run', () => {
      refreshAll().catch(() => {});
    });
    es.onerror = () => {
      el('sseIndicator').textContent = 'SSE: Reconnecting';
      el('sseIndicator').className = 'status-pill warn';
    };
    state.sse = es;
  }

  async function refreshAll() {
    if (!state.apiKey) return;
    const [sumRes, conRes, runRes, linRes, incRes, wavRes, alRes, audRes] = await Promise.all([
      api('GET', '/api/summary'),
      api('GET', '/api/contracts'),
      api('GET', '/api/quality/runs'),
      api('GET', '/api/lineage'),
      api('GET', '/api/incidents'),
      api('GET', '/api/waivers'),
      api('GET', '/api/radar/alerts'),
      api('GET', '/api/audit'),
    ]);
    renderKpis(sumRes.summary);
    renderContracts(conRes.contracts || []);
    renderRuns(runRes.runs || []);
    renderLineage(linRes.edges || []);
    renderIncidents(incRes.incidents || []);
    renderWaivers(wavRes.waivers || []);
    renderAlerts(alRes.alerts || []);
    renderAudit(audRes);

    el('authStatus').textContent = `${sumRes.actor?.role || 'connected'}`;
    el('authStatus').className = 'status-pill ok';

    try {
      const [vRes, pRes, wRes] = await Promise.all([
        api('GET', '/api/vault/artifacts'),
        api('GET', '/api/portals'),
        api('GET', '/api/webhooks'),
      ]);
      renderVault(vRes.artifacts || []);
      renderPortals(pRes.portals || []);
      renderWebhooks(wRes.webhooks || []);
    } catch {
      // Restricted role may not access admin/vault panels
    }
  }

  // Event wiring
  document.querySelectorAll('.nav-btn').forEach((btn) => {
    btn.addEventListener('click', () => switchView(btn.dataset.view));
  });

  el('connectBtn').addEventListener('click', async () => {
    state.apiKey = el('apiKeyInput').value.trim();
    if (!state.apiKey) {
      showToast('Enter a DataForge API key', true);
      return;
    }
    try {
      await refreshAll();
      connectSse();
      showToast('Connected to DataForge Workspace');
    } catch (err) {
      el('authStatus').textContent = 'Auth Failed';
      el('authStatus').className = 'status-pill fail';
      showToast(err.message, true);
    }
  });

  el('refreshAllBtn').addEventListener('click', () => refreshAll().catch((e) => showToast(e.message, true)));

  el('radarSweepBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/radar/sweep', {});
      showToast(`Radar sweep complete: ${res.newAlertsCount} new alert(s), ${res.expiredWaiversCount} expired waiver(s)`);
      await refreshAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  el('certifyPostureBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/certificates/posture', {});
      showToast(`Sealed DFPS1 Posture Cert ${res.certificate.certId}`);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  el('certifySlaBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/certificates/sla', {});
      showToast(`Sealed DFSL1 Monthly SLA Cert ${res.certificate.certId}`);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  el('toggleFreezeBtn').addEventListener('click', async () => {
    try {
      await api('POST', '/api/workspace/freeze', { frozen: !state.frozen, reason: 'Operator toggle via Studio' });
      showToast(state.frozen ? 'Workspace unfrozen' : 'Global workspace freeze activated');
      await refreshAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  function readContractForm() {
    const fd = new FormData(el('createContractForm'));
    return {
      datasetKey: fd.get('datasetKey'),
      name: fd.get('name'),
      domain: fd.get('domain'),
      tier: fd.get('tier'),
      ownerEmail: fd.get('ownerEmail'),
      freshnessSlaMinutes: Number(fd.get('freshnessSlaMinutes')),
      columns: JSON.parse(String(fd.get('columnsJson') || '[]')),
      rules: [],
    };
  }

  el('lintContractBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/contracts/lint', readContractForm());
      el('lintOutput').textContent = JSON.stringify(res.lint, null, 2);
    } catch (err) {
      el('lintOutput').textContent = err.message;
    }
  });

  el('createContractForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const res = await api('POST', '/api/contracts', readContractForm());
      el('lintOutput').textContent = JSON.stringify(res, null, 2);
      showToast(`Published contract ${res.contract.datasetKey}`);
      await refreshAll();
    } catch (err) {
      el('lintOutput').textContent = JSON.stringify(err.data || { error: err.message }, null, 2);
      showToast(err.message, true);
    }
  });

  el('diffSchemaForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.currentTarget);
    try {
      const res = await api('POST', `/api/contracts/${encodeURIComponent(fd.get('datasetKey'))}/diff-schema`, {
        observedSchema: JSON.parse(String(fd.get('observedSchemaJson') || '[]')),
      });
      el('diffOutput').textContent = JSON.stringify(res.diff, null, 2);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  el('ingestRunForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.currentTarget);
    try {
      const res = await api('POST', '/api/quality/runs', {
        datasetKey: fd.get('datasetKey'),
        freshnessLagMinutes: Number(fd.get('freshnessLagMinutes')),
        rowCount: Number(fd.get('rowCount')),
        pipelineRunRef: fd.get('pipelineRunRef'),
        observedDistribution: JSON.parse(String(fd.get('observedDistributionJson') || '{}')),
      });
      showToast(`Quality run ${res.run.id}: ${res.run.status} (${res.run.healthScore}%)`);
      await refreshAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  el('gateForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.currentTarget);
    try {
      const res = await api('POST', '/api/gate/evaluate', {
        datasetKey: fd.get('datasetKey'),
        strictWarn: fd.get('strictWarn') === 'on',
        includeUpstream: fd.get('includeUpstream') === 'on',
      });
      el('gateOutput').textContent = JSON.stringify(res, null, 2);
    } catch (err) {
      el('gateOutput').textContent = JSON.stringify(err.data || { error: err.message }, null, 2);
    }
  });

  el('blastForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.currentTarget);
    const col = String(fd.get('column') || '').trim();
    const qs = col ? `?column=${encodeURIComponent(col)}` : '';
    try {
      const res = await api('GET', `/api/lineage/${encodeURIComponent(fd.get('datasetKey'))}/blast-radius${qs}`);
      el('blastOutput').textContent = JSON.stringify(res.blastRadius, null, 2);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  el('addEdgeForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.currentTarget);
    try {
      await api('POST', '/api/lineage', {
        upstreamDatasetKey: fd.get('upstreamDatasetKey'),
        downstreamDatasetKey: fd.get('downstreamDatasetKey'),
        downstreamType: fd.get('downstreamType'),
        customerImpactArrCents: Number(fd.get('customerImpactArrCents')),
      });
      showToast('Lineage edge added');
      await refreshAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  el('waiverForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.currentTarget);
    try {
      await api('POST', '/api/waivers', {
        datasetKey: fd.get('datasetKey'),
        waiverType: fd.get('waiverType'),
        ticketRef: fd.get('ticketRef'),
        durationHours: Number(fd.get('durationHours')),
        reason: fd.get('reason'),
      });
      showToast('Waiver request submitted for independent SoD approval');
      await refreshAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  el('vaultForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.currentTarget);
    try {
      await api('POST', '/api/vault/artifacts', {
        datasetKey: fd.get('datasetKey'),
        title: fd.get('title'),
        content: fd.get('content'),
      });
      showToast('Artifact encrypted & stored in AES-256-GCM Vault');
      await refreshAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  el('rotateKekBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/vault/rotate-kek', {});
      showToast(`Vault KEK rotated -> ${res.activeKekId} (${res.rewrappedCount} re-wrapped)`);
      await refreshAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  el('portalForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.currentTarget);
    const domains = String(fd.get('allowedDomains') || '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    try {
      await api('POST', '/api/portals', {
        consumerName: fd.get('consumerName'),
        slug: fd.get('slug'),
        pin: fd.get('pin'),
        allowedDomains: domains,
      });
      showToast('Zero-Leakage Consumer SLA Portal created');
      await refreshAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  el('webhookForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.currentTarget);
    try {
      await api('POST', '/api/webhooks', {
        name: fd.get('name'),
        url: fd.get('url'),
      });
      showToast('Webhook registered');
      await refreshAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  el('rotateJwksBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/keys/rotate-signing', {});
      showToast(`Ed25519 JWKS rotated -> activeKid ${res.activeKid}`);
    } catch (err) {
      showToast(err.message, true);
    }
  });
})();
