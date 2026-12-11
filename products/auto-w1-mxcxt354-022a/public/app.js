(function () {
  let facilitiesCache = [];
  let eventSource = null;

  const $ = (id) => document.getElementById(id);

  function getApiKey() {
    return ($('apiKeyInput')?.value || '').trim();
  }

  async function api(method, route, body) {
    const headers = { 'Content-Type': 'application/json' };
    const key = getApiKey();
    if (key) headers['X-API-Key'] = key;
    const res = await fetch(route, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let data = null;
    try {
      data = JSON.parse(text);
    } catch {
      data = { raw: text };
    }
    return { status: res.status, ok: res.ok, data };
  }

  function setText(el, text) {
    if (el) el.textContent = String(text ?? '');
  }

  function populateFacilitySelects() {
    const ids = [
      'gateFacilitySelect',
      'telFacilitySelect',
      'ctrlFacilitySelect',
      'vaultFacilitySelect',
      'incFacilitySelect',
    ];
    for (const selectId of ids) {
      const sel = $(selectId);
      if (!sel) continue;
      const prev = sel.value;
      sel.textContent = '';
      for (const f of facilitiesCache) {
        const opt = document.createElement('option');
        opt.value = f.id;
        opt.textContent = `${f.name} (${f.jurisdiction})`;
        sel.appendChild(opt);
      }
      if (prev && facilitiesCache.some((f) => f.id === prev)) {
        sel.value = prev;
      }
    }
  }

  function renderFleetTable() {
    const tbody = $('fleetTableBody');
    if (!tbody) return;
    tbody.textContent = '';
    for (const f of facilitiesCache) {
      const tr = document.createElement('tr');
      const idSummary = Object.values(f.identifiers || {}).filter(Boolean).join(' • ') || 'None';
      const cells = [
        `${f.name}\n${f.id}`,
        `${f.facilityType} / ${f.jurisdiction}`,
        idSummary,
        f.classification?.riskTier || '--',
        `${f.postureSummary?.scorePct ?? '--'}% (${f.postureSummary?.auditRegressionGatePassed ? 'READY' : 'BLOCKED'})`,
      ];
      cells.forEach((txt, idx) => {
        const td = document.createElement('td');
        if (idx === 2) td.className = 'mono';
        td.textContent = txt;
        tr.appendChild(td);
      });
      const actionTd = document.createElement('td');
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'btn-secondary';
      btn.textContent = 'Controls';
      btn.addEventListener('click', () => {
        $('ctrlFacilitySelect').value = f.id;
        switchTab('controls');
        loadControls(f.id);
      });
      actionTd.appendChild(btn);
      tr.appendChild(actionTd);
      tbody.appendChild(tr);
    }
  }

  async function refreshHealth() {
    const res = await api('GET', '/api/v1/health');
    if (!res.ok) return;
    const h = res.data;
    setText($('kpiFacilities'), h.facilityCount);
    setText($('kpiAuditChain'), h.auditChainIntact ? `INTACT (${h.auditChainLength})` : 'BROKEN');
    setText($('kpiKeyKid'), h.activeKeyKid || 'N/A');
    setText($('kpiFreeze'), h.emergencyFreeze ? 'ACTIVE (451)' : 'DISARMED');
    const banner = $('freezeBanner');
    if (banner) {
      banner.classList.toggle('active', Boolean(h.emergencyFreeze));
      setText($('freezeBannerText'), `EMERGENCY FREEZE ACTIVE (HTTP 451): ${h.freezeReason || ''}`);
    }
  }

  async function loadFacilities() {
    const res = await api('GET', '/api/v1/facilities');
    if (!res.ok) {
      setText($('fleetOutput'), JSON.stringify(res.data, null, 2));
      return;
    }
    facilitiesCache = res.data.facilities || [];
    populateFacilitySelects();
    renderFleetTable();
    if (facilitiesCache[0]) {
      await loadControls(facilitiesCache[0].id);
    }
  }

  async function loadControls(facilityId) {
    if (!facilityId) return;
    const res = await api('GET', `/api/v1/controls/${encodeURIComponent(facilityId)}`);
    if (!res.ok) return;
    const posture = res.data.posture;
    const badge = $('postureBadge');
    if (badge) {
      badge.textContent = `${posture.scorePct}% • ${posture.auditRegressionGatePassed ? 'AUDIT READY' : 'BLOCKERS ACTIVE'}`;
      badge.className = `badge ${posture.auditRegressionGatePassed ? 'badge-ok' : 'badge-danger'}`;
    }
    const tbody = $('controlsTableBody');
    tbody.textContent = '';
    for (const c of posture.controls) {
      const tr = document.createElement('tr');
      const cols = [c.id, c.domain, c.title, c.standard, c.waivable ? 'Waivable' : 'NON-WAIVABLE'];
      cols.forEach((v, i) => {
        const td = document.createElement('td');
        if (i === 0) td.className = 'mono';
        td.textContent = v;
        tr.appendChild(td);
      });
      const stTd = document.createElement('td');
      const pill = document.createElement('span');
      pill.className = `badge ${c.effectiveStatus === 'PASS' ? 'badge-ok' : c.effectiveStatus === 'WAIVED' ? 'badge-warn' : 'badge-danger'}`;
      pill.textContent = c.effectiveStatus;
      stTd.appendChild(pill);
      tr.appendChild(stTd);
      tbody.appendChild(tr);
    }
  }

  async function loadVault() {
    const res = await api('GET', '/api/v1/vault/evidence');
    if (!res.ok) return;
    const tbody = $('vaultTableBody');
    tbody.textContent = '';
    for (const ev of res.data.evidence || []) {
      const tr = document.createElement('tr');
      [ev.id, ev.title, ev.category, `v${ev.kekVersion}`, ev.legalHold ? 'LOCKED' : 'No', ev.retentionUntil].forEach(
        (v, i) => {
          const td = document.createElement('td');
          if (i === 0 || i === 5) td.className = 'mono';
          td.textContent = String(v);
          tr.appendChild(td);
        }
      );
      tbody.appendChild(tr);
    }
  }

  function connectSse() {
    if (eventSource) {
      eventSource.close();
      eventSource = null;
    }
    const feed = $('sseFeed');
    const url = `/api/v1/events?apiKey=${encodeURIComponent(getApiKey())}`;
    eventSource = new EventSource(url);
    const pushLine = (label, data) => {
      if (!feed) return;
      const line = `[${new Date().toISOString()}] ${label}: ${data}\n`;
      feed.textContent = (line + feed.textContent).slice(0, 6000);
    };
    eventSource.addEventListener('connected', (e) => pushLine('CONNECTED', e.data));
    eventSource.addEventListener('telemetry.offshore', (e) => pushLine('TELEMETRY', e.data));
    eventSource.addEventListener('gate.safety_plc', (e) => pushLine('SAFETY_GATE', e.data));
    eventSource.addEventListener('gate.firmware_ota', (e) => pushLine('OTA_GATE', e.data));
    eventSource.addEventListener('incident.recorded', (e) => pushLine('INCIDENT', e.data));
    eventSource.addEventListener('emergency.freeze', (e) => {
      pushLine('EMERGENCY_FREEZE', e.data);
      refreshHealth();
    });
  }

  function switchTab(tabName) {
    document.querySelectorAll('.tab-btn').forEach((b) => {
      b.classList.toggle('active', b.dataset.tab === tabName);
    });
    document.querySelectorAll('.panel').forEach((p) => {
      p.classList.toggle('active', p.id === `tab-${tabName}`);
    });
  }

  document.querySelectorAll('.tab-btn').forEach((btn) => {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  });

  $('connectBtn')?.addEventListener('click', async () => {
    await refreshHealth();
    await loadFacilities();
    await loadVault();
    connectSse();
  });

  $('registerFacilityBtn')?.addEventListener('click', async () => {
    const res = await api('POST', '/api/v1/facilities', {
      name: $('regName').value,
      facilityType: $('regType').value,
      jurisdiction: $('regJurisdiction').value,
      apiWellNumber: $('regApiWell').value || undefined,
      bseeComplexId: $('regBsee').value || undefined,
      imoNumber: $('regImo').value || undefined,
      waterDepthMeters: Number($('regDepth').value),
      wellPressurePsi: Number($('regPsi').value),
    });
    setText($('fleetOutput'), JSON.stringify(res.data, null, 2));
    if (res.ok) {
      await refreshHealth();
      await loadFacilities();
    }
  });

  $('runSafetyGateBtn')?.addEventListener('click', async () => {
    const res = await api('POST', '/api/v1/gates/safety-plc', {
      facilityId: $('gateFacilitySelect').value,
      bopClosureTimeSec: Number($('gateBopSec').value),
      safetyPlcKeySwitch: $('gateKeySwitch').value,
      h2sTripPpm: Number($('gateH2sTrip').value),
      lelTripPct: Number($('gateLelTrip').value),
      fpsoIgsO2Pct: Number($('gateIgsO2').value),
    });
    setText($('safetyGateOutput'), JSON.stringify(res.data, null, 2));
  });

  $('runOtaGateBtn')?.addEventListener('click', async () => {
    const checked = $('otaBarrier').checked;
    const res = await api('POST', '/api/v1/gates/firmware-ota', {
      facilityId: $('gateFacilitySelect').value,
      firmwareVersion: $('otaVersion').value,
      signatureAlg: $('otaAlg').value,
      sha256Digest: 'a'.repeat(64),
      sbomFormat: $('otaSbom').value,
      cisaKevCount: 0,
      criticalCveCount: 0,
      hilResponseMs: Number($('otaHilMs').value),
      canaryPct: Number($('otaCanary').value),
      outOfHoleOrBarrierVerified: checked,
      dualBarrierTested: checked,
      lotoApplied: checked,
    });
    setText($('otaGateOutput'), JSON.stringify(res.data, null, 2));
  });

  $('runTelemetryBtn')?.addEventListener('click', async () => {
    const res = await api('POST', '/api/v1/telemetry/offshore', {
      facilityId: $('telFacilitySelect').value,
      bopAccumulatorPsi: Number($('telBopPsi').value),
      wellheadAnnulusPsi: Number($('telWellPsi').value),
      mudPitGainBbl: Number($('telPitGain').value),
      h2sPpm: Number($('telH2s').value),
      fpsoTankO2Pct: Number($('telIgsO2').value),
    });
    setText($('telemetryOutput'), JSON.stringify(res.data, null, 2));
  });

  $('refreshControlsBtn')?.addEventListener('click', () => {
    loadControls($('ctrlFacilitySelect').value);
  });

  $('ctrlFacilitySelect')?.addEventListener('change', (e) => {
    loadControls(e.target.value);
  });

  $('sealEvidenceBtn')?.addEventListener('click', async () => {
    const res = await api('POST', '/api/v1/vault/evidence', {
      facilityId: $('vaultFacilitySelect').value,
      title: $('vaultTitle').value || 'Offshore BOP Evidence Record',
      category: $('vaultCategory').value,
      content: $('vaultContent').value,
    });
    setText($('vaultOutput'), JSON.stringify(res.data, null, 2));
    if (res.ok) await loadVault();
  });

  $('rotateKekBtn')?.addEventListener('click', async () => {
    const res = await api('POST', '/api/v1/vault/rotate-kek', {});
    setText($('vaultOutput'), JSON.stringify(res.data, null, 2));
    if (res.ok) await loadVault();
  });

  $('logIncidentBtn')?.addEventListener('click', async () => {
    const res = await api('POST', '/api/v1/incidents', {
      facilityId: $('incFacilitySelect').value,
      title: $('incTitle').value || 'Offshore OT Security Event',
      severity: $('incSeverity').value,
      outageDays: Number($('incDays').value),
      rigDayRateUsd: Number($('incDayRate').value),
    });
    setText($('incidentOutput'), JSON.stringify(res.data, null, 2));
  });

  $('sealAuditPackBtn')?.addEventListener('click', async () => {
    const fid = $('incFacilitySelect').value || facilitiesCache[0]?.id;
    const res = await api('POST', `/api/v1/audit-pack/${encodeURIComponent(fid)}`, {});
    setText($('exportOutput'), JSON.stringify(res.data, null, 2));
  });

  async function downloadWithKey(url, fallbackFilename) {
    const res = await fetch(url, { headers: { 'X-API-Key': getApiKey() } });
    const text = await res.text();
    if (!res.ok) {
      setText($('exportOutput'), text);
      return;
    }
    const blob = new Blob([text], { type: res.headers.get('content-type') || 'text/plain' });
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = fallbackFilename;
    link.click();
    URL.revokeObjectURL(link.href);
  }

  $('openDossierBtn')?.addEventListener('click', async () => {
    const fid = $('incFacilitySelect').value || facilitiesCache[0]?.id;
    const res = await fetch(`/api/v1/dossier/${encodeURIComponent(fid)}`, {
      headers: { 'X-API-Key': getApiKey() },
    });
    const html = await res.text();
    const blob = new Blob([html], { type: 'text/html; charset=utf-8' });
    window.open(URL.createObjectURL(blob), '_blank', 'noopener');
  });

  $('exportFacilitiesCsvBtn')?.addEventListener('click', () => {
    downloadWithKey('/api/v1/exports/csv?type=facilities', 'rigsecforge-facilities.csv');
  });

  $('exportAuditCsvBtn')?.addEventListener('click', () => {
    downloadWithKey('/api/v1/exports/csv?type=audit', 'rigsecforge-audit-chain.csv');
  });

  // Initial load
  refreshHealth().then(() => {
    loadFacilities();
    loadVault();
    connectSse();
  });
})();
