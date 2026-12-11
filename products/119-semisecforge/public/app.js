'use strict';

(function initStudio() {
  const state = {
    apiKey: document.getElementById('apiKeyInput').value.trim(),
    pin: document.getElementById('pinInput').value.trim(),
    overview: null,
    selectedFabId: 'fab_us_az_300mm_01',
    globalFreeze: false,
  };

  function el(tag, text, className) {
    const node = document.createElement(tag);
    if (text !== undefined && text !== null) node.textContent = String(text);
    if (className) node.className = className;
    return node;
  }

  function setStatus(msg) {
    document.getElementById('statusBanner').textContent = msg;
  }

  async function api(method, url, body) {
    const headers = { 'X-API-Key': state.apiKey };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(url, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const ct = res.headers.get('content-type') || '';
    const data = ct.includes('application/json') ? await res.json() : await res.text();
    if (!res.ok) {
      throw new Error((data && data.message) || `HTTP ${res.status}`);
    }
    return data;
  }

  function makeBadge(text, variant) {
    return el('span', text, `badge ${variant}`);
  }

  function renderOverview(ov) {
    state.overview = ov;
    state.globalFreeze = Boolean(ov.globalFreeze);
    const kpiGrid = document.getElementById('kpiGrid');
    const cards = [
      ['Total Fabs', ov.totalFabs, 'Registered semiconductor facilities'],
      ['Cleared Move-In', ov.clearedFabs, 'SEMI E187/E188 PASS'],
      ['Blocked Fabs', ov.blockedFabs, 'Action required before tool move-in'],
      ['Open Incidents', ov.openIncidents, `Overdue: ${ov.overdueIncidents}`],
      ['Total Exposure', `$${Number(ov.financialExposure.totalExposureUsd).toLocaleString()}`, 'Exact BigInt Wafer + MSA + Fine'],
    ];
    kpiGrid.replaceChildren(
      ...cards.map(([title, val, sub]) => {
        const c = el('div', null, 'card');
        c.appendChild(el('h3', title));
        c.appendChild(el('div', val, 'metric'));
        c.appendChild(el('div', sub, 'sub'));
        return c;
      })
    );

    const tbody = document.getElementById('overviewFabsBody');
    const select = document.getElementById('fabSelect');
    const rows = [];
    const opts = [];
    for (const f of ov.fabs || []) {
      const tr = document.createElement('tr');
      tr.appendChild(el('td', f.fabName));
      tr.appendChild(el('td', f.siteRegistrationId));
      tr.appendChild(el('td', f.jurisdiction));
      tr.appendChild(el('td', f.riskTier));
      tr.appendChild(el('td', `${f.readinessPct}% (${f.controlsImplemented}/${f.controlsTotal})`));
      tr.appendChild(el('td', `$${Number(f.financialExposure.totalExposureUsd).toLocaleString()}`));
      const tdGate = document.createElement('td');
      tdGate.appendChild(makeBadge(f.gateStatus, f.gateStatus === 'PASS' ? 'pass' : 'block'));
      tr.appendChild(tdGate);
      rows.push(tr);

      const opt = el('option', `${f.fabName} (${f.fabId})`);
      opt.value = f.fabId;
      if (f.fabId === state.selectedFabId) opt.selected = true;
      opts.push(opt);
    }
    tbody.replaceChildren(...rows);
    select.replaceChildren(...opts);
    if (ov.fabs && ov.fabs.length > 0 && !ov.fabs.some((f) => f.fabId === state.selectedFabId)) {
      state.selectedFabId = ov.fabs[0].fabId;
    }
  }

  async function loadFabDetails() {
    if (!state.selectedFabId) return;
    const data = await api('GET', `/api/fabs/${encodeURIComponent(state.selectedFabId)}`);
    const tbody = document.getElementById('controlsBody');
    const rows = (data.controls || []).map((c) => {
      const tr = document.createElement('tr');
      tr.appendChild(el('td', c.code));
      tr.appendChild(el('td', c.pillar));
      tr.appendChild(el('td', c.title));
      const tdStatus = document.createElement('td');
      tdStatus.appendChild(makeBadge(c.status, c.status === 'IMPLEMENTED' ? 'pass' : 'warn'));
      tr.appendChild(tdStatus);
      const tdAct = document.createElement('td');
      const btn = el('button', c.status === 'IMPLEMENTED' ? 'Mark In-Progress' : 'Mark Implemented', 'secondary');
      btn.type = 'button';
      btn.addEventListener('click', async () => {
        try {
          const next = c.status === 'IMPLEMENTED' ? 'IN_PROGRESS' : 'IMPLEMENTED';
          await api('PATCH', `/api/fabs/${encodeURIComponent(state.selectedFabId)}/controls/${encodeURIComponent(c.code)}`, { status: next });
          setStatus(`Updated control ${c.code} to ${next}`);
          await refreshAll();
        } catch (err) {
          setStatus(`Error: ${err.message}`);
        }
      });
      tdAct.appendChild(btn);
      tr.appendChild(tdAct);
      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  async function loadOperationalTables() {
    const [toolsRes, mfeiRes, patchesRes, incRes, vndRes, waiRes, vaultRes, audRes] = await Promise.all([
      api('GET', '/api/tools'),
      api('GET', '/api/mfei-audits'),
      api('GET', '/api/patches'),
      api('GET', '/api/incidents'),
      api('GET', '/api/vendors'),
      api('GET', '/api/waivers'),
      api('GET', '/api/vault'),
      api('GET', '/api/audit'),
    ]);

    document.getElementById('toolsBody').replaceChildren(
      ...(toolsRes.tools || []).map((t) => {
        const tr = document.createElement('tr');
        tr.appendChild(el('td', t.equipmentId));
        tr.appendChild(el('td', t.toolName));
        tr.appendChild(el('td', t.controllerOs));
        tr.appendChild(el('td', t.hsmsCryptoSuite));
        const tdSt = document.createElement('td');
        tdSt.appendChild(makeBadge(t.status, t.status === 'APPROVED' ? 'pass' : 'warn'));
        tr.appendChild(tdSt);
        const tdAct = document.createElement('td');
        if (t.status !== 'APPROVED') {
          const btn = el('button', 'Approve (SMTL1)', 'secondary');
          btn.type = 'button';
          btn.addEventListener('click', async () => {
            try {
              await api('POST', `/api/tools/${encodeURIComponent(t.id)}/approve`, { pin: state.pin });
              setStatus(`Approved tool ${t.equipmentId}`);
              await refreshAll();
            } catch (err) {
              setStatus(`Approve tool failed: ${err.message}`);
            }
          });
          tdAct.appendChild(btn);
        }
        tr.appendChild(tdAct);
        return tr;
      })
    );

    document.getElementById('mfeiBody').replaceChildren(
      ...(mfeiRes.mfeiAudits || []).map((a) => {
        const tr = document.createElement('tr');
        tr.appendChild(el('td', a.id));
        tr.appendChild(el('td', a.equipmentId));
        tr.appendChild(el('td', a.malwareScanEnginesCount));
        tr.appendChild(el('td', a.signatureAgeHours));
        tr.appendChild(el('td', a.malwareFindingsCount));
        const tdSt = document.createElement('td');
        tdSt.appendChild(makeBadge(a.status, a.status === 'APPROVED' ? 'pass' : 'warn'));
        tr.appendChild(tdSt);
        return tr;
      })
    );

    document.getElementById('patchesBody').replaceChildren(
      ...(patchesRes.patches || []).map((p) => {
        const tr = document.createElement('tr');
        tr.appendChild(el('td', p.packageTag));
        tr.appendChild(el('td', p.equipmentId));
        tr.appendChild(el('td', p.patchType));
        const tdSt = document.createElement('td');
        tdSt.appendChild(makeBadge(p.status, p.status === 'APPROVED' ? 'pass' : 'warn'));
        tr.appendChild(tdSt);
        return tr;
      })
    );

    document.getElementById('incidentsBody').replaceChildren(
      ...(incRes.incidents || []).map((i) => {
        const tr = document.createElement('tr');
        tr.appendChild(el('td', i.id));
        tr.appendChild(el('td', i.severity));
        tr.appendChild(el('td', i.title));
        tr.appendChild(el('td', `${i.statutoryWindowHours}h`));
        const tdSt = document.createElement('td');
        tdSt.appendChild(makeBadge(i.status, i.status === 'CLOSED' ? 'pass' : 'block'));
        tr.appendChild(tdSt);
        const tdAct = document.createElement('td');
        if (i.status !== 'CLOSED') {
          const nBtn = el('button', 'Notify CSIRT', 'secondary');
          nBtn.type = 'button';
          nBtn.addEventListener('click', async () => {
            try {
              await api('POST', `/api/incidents/${encodeURIComponent(i.id)}/notify`, { notifiedAuthority: 'Fab-CSIRT / NIS2' });
              setStatus(`Logged Fab-CSIRT notice for ${i.id}`);
              await refreshAll();
            } catch (err) {
              setStatus(`Error: ${err.message}`);
            }
          });
          tdAct.appendChild(nBtn);
        }
        tr.appendChild(tdAct);
        return tr;
      })
    );

    document.getElementById('vendorsBody').replaceChildren(
      ...(vndRes.vendors || []).map((v) => {
        const tr = document.createElement('tr');
        tr.appendChild(el('td', v.vendorName));
        tr.appendChild(el('td', v.vendorRole));
        tr.appendChild(el('td', v.submissionSource));
        const tdSt = document.createElement('td');
        tdSt.appendChild(makeBadge(v.status, v.status === 'APPROVED' ? 'pass' : 'warn'));
        tr.appendChild(tdSt);
        const tdAct = document.createElement('td');
        if (v.status !== 'APPROVED') {
          const btn = el('button', 'Approve OEM (SMVN1)', 'secondary');
          btn.type = 'button';
          btn.addEventListener('click', async () => {
            try {
              await api('POST', `/api/vendors/${encodeURIComponent(v.id)}/approve`, { pin: state.pin });
              setStatus(`Approved Tool OEM ${v.vendorName}`);
              await refreshAll();
            } catch (err) {
              setStatus(`Error: ${err.message}`);
            }
          });
          tdAct.appendChild(btn);
        }
        tr.appendChild(tdAct);
        return tr;
      })
    );

    document.getElementById('waiversBody').replaceChildren(
      ...(waiRes.waivers || []).map((w) => {
        const tr = document.createElement('tr');
        tr.appendChild(el('td', w.id));
        tr.appendChild(el('td', w.fabId));
        tr.appendChild(el('td', w.controlCode));
        const tdSt = document.createElement('td');
        tdSt.appendChild(makeBadge(w.status, w.status === 'APPROVED' ? 'pass' : 'warn'));
        tr.appendChild(tdSt);
        return tr;
      })
    );

    document.getElementById('vaultBody').replaceChildren(
      ...(vaultRes.records || []).map((r) => {
        const tr = document.createElement('tr');
        tr.appendChild(el('td', r.id));
        tr.appendChild(el('td', r.fabId));
        tr.appendChild(el('td', r.artifactType));
        tr.appendChild(el('td', r.title));
        tr.appendChild(el('td', `${r.retentionMonths}m`));
        tr.appendChild(el('td', r.legalHold ? 'LOCKED' : 'CLEAR'));
        return tr;
      })
    );

    document.getElementById('auditIntegrity').textContent = `Chain Valid: ${audRes.integrity.valid} | Entries: ${audRes.integrity.total} | Head: ${audRes.integrity.headHash}`;
    document.getElementById('auditBody').replaceChildren(
      ...(audRes.entries || []).slice(0, 40).map((e) => {
        const tr = document.createElement('tr');
        tr.appendChild(el('td', e.seq));
        tr.appendChild(el('td', e.action));
        tr.appendChild(el('td', `${e.actorId} (${e.actorRole})`));
        tr.appendChild(el('td', `${e.resourceType || ''}:${e.resourceId || ''}`));
        tr.appendChild(el('td', e.ts));
        return tr;
      })
    );
  }

  async function refreshAll() {
    state.apiKey = document.getElementById('apiKeyInput').value.trim();
    state.pin = document.getElementById('pinInput').value.trim();
    const me = await api('GET', '/api/me');
    const ov = await api('GET', '/api/overview');
    renderOverview(ov);
    await loadFabDetails();
    await loadOperationalTables();
    setStatus(`Connected as ${me.name} (${me.role}) | Cleared Fabs: ${ov.clearedFabs}/${ov.totalFabs}`);
  }

  document.getElementById('navTabs').addEventListener('click', (ev) => {
    const btn = ev.target.closest('button[data-tab]');
    if (!btn) return;
    const target = btn.getAttribute('data-tab');
    for (const b of document.querySelectorAll('#navTabs button')) {
      b.classList.toggle('active', b === btn);
    }
    for (const p of document.querySelectorAll('section.panel')) {
      p.classList.toggle('active', p.id === `tab-${target}`);
    }
  });

  document.getElementById('connectBtn').addEventListener('click', () => {
    refreshAll().catch((err) => setStatus(`Auth error: ${err.message}`));
  });

  document.getElementById('fabSelect').addEventListener('change', (ev) => {
    state.selectedFabId = ev.target.value;
    loadFabDetails().catch((err) => setStatus(`Error: ${err.message}`));
  });

  document.getElementById('loadFabDetailBtn').addEventListener('click', () => {
    loadFabDetails().catch((err) => setStatus(`Error: ${err.message}`));
  });

  document.getElementById('certifyFabBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', `/api/fabs/${encodeURIComponent(state.selectedFabId)}/certify`, { pin: state.pin });
      setStatus(`Certified fab ${state.selectedFabId} with SMFB1 key ${res.kid}`);
      await refreshAll();
    } catch (err) {
      setStatus(`Certify failed: ${err.message}`);
    }
  });

  document.getElementById('createFabForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      const res = await api('POST', '/api/fabs', Object.fromEntries(fd.entries()));
      state.selectedFabId = res.fab.id;
      setStatus(`Registered fab ${res.fab.name} (${res.fab.id})`);
      ev.target.reset();
      await refreshAll();
    } catch (err) {
      setStatus(`Create fab failed: ${err.message}`);
    }
  });

  document.getElementById('runRadarBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/radar/run', { force: true });
      setStatus(`Sealed Fab Fleet Posture Radar SMPR1 (${res.kid})`);
      await refreshAll();
    } catch (err) {
      setStatus(`Radar error: ${err.message}`);
    }
  });

  document.getElementById('rotateEdBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/keys/rotate', {});
      setStatus(`Rotated Ed25519 JWKS active key to ${res.kid}`);
      await refreshAll();
    } catch (err) {
      setStatus(`Key rotation error: ${err.message}`);
    }
  });

  document.getElementById('rotateKekBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/vault/rotate-kek', {});
      setStatus(`Rotated Vault KEK to ${res.newKekId} (${res.rewrapped} DEKs rewrapped)`);
      await refreshAll();
    } catch (err) {
      setStatus(`KEK rotation error: ${err.message}`);
    }
  });

  document.getElementById('toggleFreezeBtn').addEventListener('click', async () => {
    try {
      const next = !state.globalFreeze;
      await api('POST', '/api/governance/freeze', { frozen: next, reason: next ? 'Operator emergency cleanroom freeze' : '' });
      setStatus(next ? 'Global Cleanroom Move-In Freeze ENABLED' : 'Global Cleanroom Freeze CLEARED');
      await refreshAll();
    } catch (err) {
      setStatus(`Freeze error: ${err.message}`);
    }
  });

  document.getElementById('exportDossierJsonBtn').addEventListener('click', async () => {
    try {
      const doc = await api('GET', `/api/exports/fabs/${encodeURIComponent(state.selectedFabId)}/dossier.json`);
      document.getElementById('exportPreview').textContent = JSON.stringify(doc, null, 2).slice(0, 3500);
    } catch (err) {
      setStatus(`Export error: ${err.message}`);
    }
  });

  document.getElementById('exportDossierHtmlBtn').addEventListener('click', async () => {
    try {
      const html = await api('GET', `/api/exports/fabs/${encodeURIComponent(state.selectedFabId)}/dossier.html`);
      document.getElementById('exportPreview').textContent = String(html).slice(0, 3500);
    } catch (err) {
      setStatus(`Export error: ${err.message}`);
    }
  });

  document.getElementById('exportToolsCsvBtn').addEventListener('click', async () => {
    try {
      const csv = await api('GET', '/api/exports/tools.csv');
      document.getElementById('exportPreview').textContent = String(csv);
    } catch (err) {
      setStatus(`Export error: ${err.message}`);
    }
  });

  document.getElementById('exportIncidentsCsvBtn').addEventListener('click', async () => {
    try {
      const csv = await api('GET', '/api/exports/incidents.csv');
      document.getElementById('exportPreview').textContent = String(csv);
    } catch (err) {
      setStatus(`Export error: ${err.message}`);
    }
  });

  refreshAll().catch((err) => setStatus(`Initial load note: ${err.message}`));
})();
