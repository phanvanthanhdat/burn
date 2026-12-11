'use strict';

(function initSanctionForgeStudio() {
  const apiKeyInput = document.getElementById('apiKeyInput');
  const statusBanner = document.getElementById('statusBanner');

  let currentFreezeActive = false;

  function getApiKey() {
    return apiKeyInput ? apiKeyInput.value.trim() : '';
  }

  function setStatus(msg) {
    if (statusBanner) statusBanner.textContent = msg;
  }

  async function api(method, path, body) {
    const opts = {
      method,
      headers: {
        'X-API-Key': getApiKey(),
      },
    };
    if (body !== undefined) {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(path, opts);
    const data = await res.json().catch(() => ({}));
    if (!res.ok && res.status !== 409 && res.status !== 423) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return { status: res.status, data };
  }

  function clearNode(el) {
    while (el && el.firstChild) el.removeChild(el.firstChild);
  }

  function makeCell(text, badgeClass) {
    const td = document.createElement('td');
    if (badgeClass) {
      const span = document.createElement('span');
      span.className = `badge ${badgeClass}`;
      span.textContent = text;
      td.appendChild(span);
    } else {
      td.textContent = text === null || text === undefined ? '' : String(text);
    }
    return td;
  }

  function statusBadgeClass(status) {
    const s = String(status || '').toUpperCase();
    if (s === 'CLEAR' || s === 'ALLOW' || s === 'APPROVED' || s === 'FALSE_POSITIVE_CLEARED') return 'badge-ok';
    if (s.includes('BLOCK') || s.includes('TRUE_MATCH') || s === 'DIRECT_SDN') return 'badge-danger';
    return 'badge-warn';
  }

  async function loadOverview() {
    const { data } = await api('GET', '/api/overview');
    currentFreezeActive = Boolean(data.freeze && data.freeze.active);
    setStatus(
      `Connected as ${data.actor.name} (${data.actor.role}) | Org: ${data.workspace.organizationName} | Gate: ${data.gate.decision} | Audit Chain: ${data.metrics.auditChain.valid ? 'VERIFIED' : 'TAMPERED'}`
    );

    const kpiGrid = document.getElementById('kpiGrid');
    clearNode(kpiGrid);
    const kpis = [
      ['Gate Decision', data.gate.decision],
      ['Watchlist Entries', data.metrics.watchlistCount],
      ['Cleared Accounts', `${data.metrics.clearedAccounts}/${data.metrics.accountsCount}`],
      ['Open Screening Hits', data.metrics.openHits],
      ['OFAC 50% Blocked', data.metrics.ubo50PctBlocked],
      ['Classified Products', data.metrics.classifiedProducts],
    ];
    for (const [label, value] of kpis) {
      const card = document.createElement('div');
      card.className = 'card';
      const l = document.createElement('div');
      l.className = 'kpi-label';
      l.textContent = label;
      const v = document.createElement('div');
      v.className = 'kpi-value';
      v.textContent = String(value);
      card.appendChild(l);
      card.appendChild(v);
      kpiGrid.appendChild(card);
    }

    const accRes = await api('GET', '/api/accounts');
    const tbody = document.getElementById('overviewAccountsBody');
    clearNode(tbody);
    for (const a of accRes.data.accounts || []) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(a.id));
      tr.appendChild(makeCell(a.legalName));
      tr.appendChild(makeCell(a.country));
      tr.appendChild(makeCell(a.screeningStatus, statusBadgeClass(a.screeningStatus)));
      tr.appendChild(makeCell(a.lastCertificateId || 'N/A'));
      tbody.appendChild(tr);
    }
  }

  async function loadWatchlists() {
    const { data } = await api('GET', '/api/watchlists');
    const tbody = document.getElementById('watchlistsBody');
    clearNode(tbody);
    for (const e of data.entries || []) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(e.id));
      tr.appendChild(makeCell(e.listSource, 'badge-info'));
      tr.appendChild(makeCell(e.program));
      tr.appendChild(makeCell(e.primaryName));
      tr.appendChild(makeCell((e.aliases || []).join(', ')));
      tbody.appendChild(tr);
    }
  }

  async function loadUbo() {
    const { data } = await api('GET', '/api/ubo/graph');
    const tbody = document.getElementById('uboBody');
    clearNode(tbody);
    for (const u of data.evaluations || []) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(u.entityId));
      tr.appendChild(makeCell(u.name));
      tr.appendChild(makeCell(u.country || ''));
      tr.appendChild(makeCell(u.directlySanctioned ? 'YES' : 'NO'));
      tr.appendChild(makeCell(`${(u.effectiveBlockedBps / 100).toFixed(2)}% (${u.effectiveBlockedBps} bps)`));
      const st = u.directlySanctioned ? 'DIRECT_SDN' : u.status;
      tr.appendChild(makeCell(st, statusBadgeClass(st)));
      tbody.appendChild(tr);
    }
  }

  async function loadHitsAndWaivers() {
    const hitRes = await api('GET', '/api/hits');
    const hBody = document.getElementById('hitsBody');
    clearNode(hBody);
    for (const h of hitRes.data.hits || []) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(h.id));
      tr.appendChild(makeCell(h.subjectName));
      tr.appendChild(makeCell(`${h.watchlistPrimaryName} (${h.listSource})`));
      tr.appendChild(makeCell(String(h.score)));
      tr.appendChild(makeCell(h.status, statusBadgeClass(h.status)));
      tr.appendChild(makeCell(h.resolutionCertId || 'Pending'));
      hBody.appendChild(tr);
    }

    const wRes = await api('GET', '/api/waivers');
    const wBody = document.getElementById('waiversBody');
    clearNode(wBody);
    for (const w of wRes.data.waivers || []) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(w.id));
      tr.appendChild(makeCell(w.waiverType));
      tr.appendChild(makeCell(w.accountId || 'workspace'));
      tr.appendChild(makeCell(w.status, statusBadgeClass(w.status)));
      tr.appendChild(makeCell(w.expiresAt || ''));
      tr.appendChild(makeCell(w.certificateId || 'Pending'));
      wBody.appendChild(tr);
    }
  }

  async function loadExports() {
    const { data } = await api('GET', '/api/exports/products');
    const tbody = document.getElementById('productsBody');
    clearNode(tbody);
    for (const p of data.products || []) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(p.id));
      tr.appendChild(makeCell(p.name));
      tr.appendChild(makeCell(p.version));
      tr.appendChild(makeCell(p.eccn, 'badge-info'));
      tr.appendChild(makeCell(p.licenseException));
      tr.appendChild(makeCell(p.certificateId || ''));
      tbody.appendChild(tr);
    }
  }

  async function loadVault() {
    const { data } = await api('GET', '/api/vault/artifacts');
    const tbody = document.getElementById('vaultBody');
    clearNode(tbody);
    for (const a of data.artifacts || []) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(a.id));
      tr.appendChild(makeCell(a.title));
      tr.appendChild(makeCell(a.category));
      tr.appendChild(makeCell(a.kekId));
      tr.appendChild(makeCell(a.legalHold ? 'LOCKED (5-Yr Hold)' : 'None', a.legalHold ? 'badge-warn' : 'badge-ok'));
      tr.appendChild(makeCell(a.shredded ? 'SHREDDED' : 'ENCRYPTED'));
      tbody.appendChild(tr);
    }
  }

  async function loadGovernance() {
    const pRes = await api('GET', '/api/portals');
    const pBody = document.getElementById('portalsBody');
    clearNode(pBody);
    for (const p of pRes.data.portals || []) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(p.slug));
      tr.appendChild(makeCell(p.title));
      tr.appendChild(makeCell(p.auditorOrg));
      tr.appendChild(makeCell(String(p.notesCount)));
      pBody.appendChild(tr);
    }

    const aRes = await api('GET', '/api/audit');
    const auditMeta = document.getElementById('auditMeta');
    auditMeta.textContent = `SHA-256 Chain Status: ${aRes.data.verification.valid ? 'VERIFIED' : 'TAMPERED'} | Total Entries: ${aRes.data.verification.total} | Head: ${(aRes.data.verification.headHash || '').slice(0, 16)}...`;
    const aBody = document.getElementById('auditBody');
    clearNode(aBody);
    for (const entry of (aRes.data.entries || []).slice(-25).reverse()) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(String(entry.seq)));
      tr.appendChild(makeCell(entry.timestamp));
      tr.appendChild(makeCell(entry.actor));
      tr.appendChild(makeCell(entry.action));
      tr.appendChild(makeCell(`${entry.resourceType}:${entry.resourceId}`));
      aBody.appendChild(tr);
    }
  }

  async function refreshAll() {
    try {
      await loadOverview();
      await loadWatchlists();
      await loadUbo();
      await loadHitsAndWaivers();
      await loadExports();
      await loadVault();
      await loadGovernance();
    } catch (err) {
      setStatus(`Error: ${err.message}`);
    }
  }

  async function downloadEndpoint(path, filename) {
    const res = await fetch(path, { headers: { 'X-API-Key': getApiKey() } });
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  // Navigation wiring
  document.querySelectorAll('.nav-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = btn.getAttribute('data-view');
      document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));
      document.querySelectorAll('.view').forEach((v) => v.classList.remove('active'));
      btn.classList.add('active');
      const sec = document.getElementById(`view-${target}`);
      if (sec) sec.classList.add('active');
    });
  });

  document.getElementById('connectBtn').addEventListener('click', refreshAll);

  document.getElementById('evalGateBtn').addEventListener('click', async () => {
    const res = await api('POST', '/api/gate/evaluate', {});
    document.getElementById('gateResultBox').textContent = JSON.stringify(res.data, null, 2);
  });

  document.getElementById('radarSweepBtn').addEventListener('click', async () => {
    const res = await api('POST', '/api/radar/sweep', {});
    document.getElementById('gateResultBox').textContent = JSON.stringify(res.data, null, 2);
    await refreshAll();
  });

  document.getElementById('toggleFreezeBtn').addEventListener('click', async () => {
    await api('POST', '/api/freeze', { active: !currentFreezeActive, reason: 'Operator studio freeze toggle' });
    await refreshAll();
  });

  document.getElementById('rotateKeysBtn').addEventListener('click', async () => {
    const res = await api('POST', '/api/keys/rotate', {});
    document.getElementById('gateResultBox').textContent = JSON.stringify(res.data, null, 2);
  });

  document.getElementById('runScreenBtn').addEventListener('click', async () => {
    const res = await api('POST', '/api/screenings', {
      name: document.getElementById('scrName').value,
      country: document.getElementById('scrCountry').value,
      ipCountry: document.getElementById('scrIpCountry').value,
      threshold: Number(document.getElementById('scrThreshold').value || 78),
    });
    document.getElementById('screenOutput').textContent = JSON.stringify(res.data, null, 2);
    await refreshAll();
  });

  document.getElementById('rescreenAllBtn').addEventListener('click', async () => {
    const res = await api('POST', '/api/screenings/rescreen-all', {});
    document.getElementById('screenOutput').textContent = JSON.stringify(res.data, null, 2);
    await refreshAll();
  });

  document.getElementById('addWatchlistBtn').addEventListener('click', async () => {
    const aliases = document.getElementById('wlAliases').value.split(',').map((s) => s.trim()).filter(Boolean);
    await api('POST', '/api/watchlists', {
      listSource: document.getElementById('wlSource').value,
      primaryName: document.getElementById('wlName').value,
      program: document.getElementById('wlProgram').value,
      aliases,
    });
    await refreshAll();
  });

  document.getElementById('classifyBtn').addEventListener('click', async () => {
    await api('POST', '/api/exports/products', {
      name: document.getElementById('prdName').value,
      version: document.getElementById('prdVersion').value,
      usesEncryption: Number(document.getElementById('prdSymBits').value) > 0,
      symmetricKeyBits: Number(document.getElementById('prdSymBits').value),
      isMassMarket: document.getElementById('prdMassMarket').value === 'true',
    });
    await refreshAll();
  });

  document.getElementById('rotateKekBtn').addEventListener('click', async () => {
    await api('POST', '/api/vault/rotate-kek', {});
    await refreshAll();
  });

  document.getElementById('dlScreeningsCsv').addEventListener('click', () => downloadEndpoint('/api/exports/screenings.csv', 'sanctionforge-screenings.csv'));
  document.getElementById('dlBisCsv').addEventListener('click', () => downloadEndpoint('/api/exports/bis-self-classification.csv', 'sanctionforge-bis-self-classification.csv'));
  document.getElementById('dlUboCsv').addEventListener('click', () => downloadEndpoint('/api/exports/ubo-register.csv', 'sanctionforge-ubo-register.csv'));
  document.getElementById('dlDossierHtml').addEventListener('click', () => downloadEndpoint('/api/exports/dossier.html', 'sanctionforge-dossier.html'));
  document.getElementById('dlForensicJson').addEventListener('click', () => downloadEndpoint('/api/exports/forensic.json', 'sanctionforge-forensic.json'));

  refreshAll();
})();
