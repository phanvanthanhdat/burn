(() => {
  const state = {
    apiKey: document.getElementById('apiKeyInput')?.value || '',
    profiles: [],
    activeProfileId: null,
    sse: null,
  };

  function el(id) {
    return document.getElementById(id);
  }

  function pill(text, cls) {
    const span = document.createElement('span');
    span.className = `pill ${cls}`;
    span.textContent = text;
    return span;
  }

  async function api(path, options = {}) {
    const resp = await fetch(path, {
      ...options,
      headers: {
        'Content-Type': 'application/json',
        'X-API-Key': state.apiKey,
        ...(options.headers || {}),
      },
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.error || `HTTP ${resp.status}`);
    }
    return data;
  }

  function showOutput(obj) {
    el('actionOutput').textContent = typeof obj === 'string' ? obj : JSON.stringify(obj, null, 2);
  }

  async function loadSummaryAndProfiles() {
    const summary = await api('/api/v1/summary');
    el('kpiProfiles').textContent = String(summary.totalProfiles);
    el('kpiVault').textContent = String(summary.vaultArtifacts);
    el('kpiAudit').textContent = summary.auditChain?.valid ? `VERIFIED (${summary.auditChain.count})` : 'BROKEN';

    const listData = await api('/api/v1/profiles');
    state.profiles = listData.profiles || [];
    renderProfileList();
    if (!state.activeProfileId && state.profiles.length > 0) {
      await selectProfile(state.profiles[0].id);
    } else if (state.activeProfileId) {
      await selectProfile(state.activeProfileId);
    }

    const badge = el('liveBadge');
    badge.textContent = 'Connected';
    badge.className = 'pill pill-ok';
  }

  function renderProfileList() {
    const ul = el('profileList');
    ul.innerHTML = '';
    for (const p of state.profiles) {
      const li = document.createElement('li');
      li.className = `profile-item${p.id === state.activeProfileId ? ' active' : ''}`;
      const title = document.createElement('div');
      title.className = 'profile-item-title';
      title.textContent = p.name;
      const sub = document.createElement('div');
      sub.className = 'profile-item-sub';
      sub.textContent = `${p.classification?.tier || 'STANDARD'} • CBOM ${p.cbomSummary?.pqcReadinessPercent ?? 0}% • Controls ${p.compliance?.scorePercent ?? 0}%`;
      li.appendChild(title);
      li.appendChild(sub);
      li.addEventListener('click', () => selectProfile(p.id));
      ul.appendChild(li);
    }
  }

  async function selectProfile(profileId) {
    state.activeProfileId = profileId;
    renderProfileList();
    const detail = await api(`/api/v1/profiles/${encodeURIComponent(profileId)}`);
    const cbom = await api(`/api/v1/profiles/${encodeURIComponent(profileId)}/cbom`);
    const vaultData = await api(`/api/v1/vault?profileId=${encodeURIComponent(profileId)}`);

    const prof = detail.profile;
    el('activeProfileTitle').textContent = prof.name;
    el('activeProfileMeta').textContent = `LEI: ${prof.lei || 'N/A'} • Tier: ${prof.classification?.tier} • Frameworks: ${(prof.classification?.frameworks || []).join(', ')}`;
    el('kpiReadiness').textContent = `${cbom.summary.pqcReadinessPercent}%`;
    el('kpiCompliance').textContent = `${detail.compliance.scorePercent}%`;

    el('dossierLink').href = `/api/v1/profiles/${encodeURIComponent(profileId)}/dossier.html?apiKey=${encodeURIComponent(state.apiKey)}`;
    el('csvLink').href = `/api/v1/profiles/${encodeURIComponent(profileId)}/export.csv?section=cbom&apiKey=${encodeURIComponent(state.apiKey)}`;

    const cbomTbody = el('cbomTableBody');
    cbomTbody.innerHTML = '';
    for (const c of cbom.components) {
      const tr = document.createElement('tr');
      const pqLevel = c.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel;
      const safe = pqLevel > 0;
      const cnsa = c.properties.find((x) => x.name === 'pqcforge:cnsa20Approved')?.value === 'true';
      const cols = [
        c['bom-ref'],
        c.name,
        c.cryptoProperties.oid || 'N/A',
        `Cat ${pqLevel}`,
        cnsa ? 'Approved' : 'No',
      ];
      for (const val of cols) {
        const td = document.createElement('td');
        td.textContent = val;
        tr.appendChild(td);
      }
      const statusTd = document.createElement('td');
      statusTd.appendChild(pill(safe ? 'QUANTUM_SAFE' : 'SHOR_VULN', safe ? 'pill-ok' : 'pill-danger'));
      tr.appendChild(statusTd);
      cbomTbody.appendChild(tr);
    }

    const ctrlTbody = el('controlsTableBody');
    ctrlTbody.innerHTML = '';
    for (const c of prof.controls) {
      const tr = document.createElement('tr');
      for (const val of [c.id, c.domain, c.title, c.nonWaivable ? 'Invariant' : 'Waivable']) {
        const td = document.createElement('td');
        td.textContent = val;
        tr.appendChild(td);
      }
      const stTd = document.createElement('td');
      const cls = c.status === 'PASS' ? 'pill-ok' : c.status === 'FAIL' ? 'pill-danger' : 'pill-warn';
      stTd.appendChild(pill(c.status, cls));
      tr.appendChild(stTd);
      ctrlTbody.appendChild(tr);
    }

    const vaultTbody = el('vaultTableBody');
    vaultTbody.innerHTML = '';
    for (const v of vaultData.artifacts || []) {
      const tr = document.createElement('tr');
      for (const val of [v.id, v.title, `${v.retentionDays}d`, v.kekId, v.legalHold ? 'LOCKED' : 'Normal']) {
        const td = document.createElement('td');
        td.textContent = val;
        tr.appendChild(td);
      }
      vaultTbody.appendChild(tr);
    }
  }

  function bindTabs() {
    const tabs = document.querySelectorAll('.tab');
    tabs.forEach((btn) => {
      btn.addEventListener('click', () => {
        tabs.forEach((t) => t.classList.remove('active'));
        document.querySelectorAll('.tab-panel').forEach((p) => p.classList.remove('active'));
        btn.classList.add('active');
        const panel = el(`tab-${btn.dataset.tab}`);
        if (panel) panel.classList.add('active');
      });
    });
  }

  el('connectBtn').addEventListener('click', async () => {
    state.apiKey = el('apiKeyInput').value.trim();
    try {
      await loadSummaryAndProfiles();
    } catch (err) {
      showOutput({ error: err.message });
    }
  });

  el('refreshBtn').addEventListener('click', () => loadSummaryAndProfiles().catch((e) => showOutput({ error: e.message })));

  el('validateBtn').addEventListener('click', async () => {
    const type = el('validatorType').value;
    const val = el('validatorInput').value.trim();
    const keyMap = { oid: 'oid', fips140: 'moduleId', lei: 'lei', 'cbom-ref': 'cbomRef' };
    try {
      const res = await api(`/api/v1/validate/${type}`, {
        method: 'POST',
        body: JSON.stringify({ [keyMap[type]]: val }),
      });
      el('validatorOutput').textContent = JSON.stringify(res, null, 2);
    } catch (err) {
      el('validatorOutput').textContent = JSON.stringify({ error: err.message }, null, 2);
    }
  });

  el('evalMoscaBtn').addEventListener('click', async () => {
    if (!state.activeProfileId) return;
    try {
      const res = await api(`/api/v1/profiles/${encodeURIComponent(state.activeProfileId)}/mosca`, {
        method: 'POST',
        body: JSON.stringify({
          dataShelfLifeYears: Number(el('moscaX').value),
          migrationLeadYears: Number(el('moscaY').value),
          crqcHorizonYears: Number(el('moscaZ').value),
          currentPrimitive: el('moscaAlg').value,
        }),
      });
      el('moscaOutput').textContent = JSON.stringify(res.assessment, null, 2);
    } catch (err) {
      el('moscaOutput').textContent = JSON.stringify({ error: err.message }, null, 2);
    }
  });

  el('runGateBtn').addEventListener('click', async () => {
    if (!state.activeProfileId) return;
    try {
      const res = await api(`/api/v1/profiles/${encodeURIComponent(state.activeProfileId)}/gates/release`, {
        method: 'POST',
        body: JSON.stringify({
          keyExchange: 'SecP384r1MLKEM1024',
          symmetricCipher: 'AES-256-GCM',
          hashAlgorithm: 'SHA-384',
          signatureAlgorithm: 'ML-DSA-87',
          tlsMinVersion: '1.3',
          hndlUrgent: true,
          hsmModuleId: 'CMVP-4921',
          hsmPqcFirmwareVerified: true,
          sp80090bEntropyHealthy: true,
          downgradeProtectionEnabled: true,
          pqcMtuTested: true,
          hardcodedCryptoOids: false,
          policyDrivenCryptoAgility: true,
          emergencyAlgorithmSwapHours: 6,
        }),
      });
      showOutput(res);
    } catch (err) {
      showOutput({ error: err.message });
    }
  });

  el('genPackBtn').addEventListener('click', async () => {
    if (!state.activeProfileId) return;
    try {
      const res = await api(`/api/v1/profiles/${encodeURIComponent(state.activeProfileId)}/audit-pack`, {
        method: 'POST',
        body: JSON.stringify({}),
      });
      showOutput(res.auditPack);
    } catch (err) {
      showOutput({ error: err.message });
    }
  });

  el('issuePortalBtn').addEventListener('click', async () => {
    if (!state.activeProfileId) return;
    try {
      const res = await api(`/api/v1/profiles/${encodeURIComponent(state.activeProfileId)}/portal-tokens`, {
        method: 'POST',
        body: JSON.stringify({ audience: 'External Auditor / Customer CISO', ttlHours: 72 }),
      });
      showOutput({
        ...res,
        portalUrl: `${window.location.origin}/portal?token=${encodeURIComponent(res.token)}`,
      });
    } catch (err) {
      showOutput({ error: err.message });
    }
  });

  bindTabs();
  loadSummaryAndProfiles().catch(() => {});
})();
