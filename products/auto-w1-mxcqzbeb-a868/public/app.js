(function () {
  const facilitySelect = document.getElementById('facilitySelect');
  const apiKeyInput = document.getElementById('apiKeyInput');
  const kpiGrid = document.getElementById('kpiGrid');
  const controlsBody = document.getElementById('controlsBody');
  const freezeBanner = document.getElementById('freezeBanner');
  const safetyGateOut = document.getElementById('safetyGateOut');
  const rfnboOut = document.getElementById('rfnboOut');
  const packOut = document.getElementById('packOut');

  let currentOverview = null;
  let sseSource = null;

  function apiKey() {
    return apiKeyInput.value.trim();
  }

  async function api(method, path, body) {
    const headers = { 'x-api-key': apiKey(), Accept: 'application/json' };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(path, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let data;
    try { data = JSON.parse(text); } catch { data = { raw: text }; }
    return { status: res.status, ok: res.ok, data };
  }

  function renderKpis(overview) {
    const k = overview.kpis;
    const usd45v = (Number(k.total45vCreditUsdCents || 0) / 100).toLocaleString('en-US', { style: 'currency', currency: 'USD' });
    freezeBanner.classList.toggle('active', Boolean(overview.emergencyFreeze?.active));
    const cards = [
      { label: 'Hydrogen Facilities', val: k.facilities, sub: `Active KID: ${k.activeSigningKid}` },
      { label: 'Safety-PLC Gates', val: k.safetyGatesRun, sub: `Firmware OTA Gates: ${k.firmwareGatesRun}` },
      { label: 'RFNBO / 45V Batches', val: `${k.rfnboQualifiedCount}/${k.rfnboBatchesVerified}`, sub: `IRA §45V Credits: ${usd45v}` },
      { label: 'Open Incidents', val: k.openIncidents, sub: '15m AHJ · 24h NIS2/CISA' },
      { label: '10-Yr AES Vault', val: k.vaultItemsActive, sub: `Ed25519 Certs: ${k.certificatesIssued}` },
      { label: 'Audit Hash Chain', val: k.auditChainValid ? 'INTACT' : 'BROKEN', sub: `${k.auditEntries} immutable entries` },
    ];
    kpiGrid.textContent = '';
    for (const c of cards) {
      const div = document.createElement('div');
      div.className = 'kpi-card';
      const lbl = document.createElement('div');
      lbl.className = 'kpi-label';
      lbl.textContent = c.label;
      const val = document.createElement('div');
      val.className = 'kpi-value';
      val.textContent = String(c.val);
      const sub = document.createElement('div');
      sub.className = 'kpi-sub';
      sub.textContent = c.sub;
      div.append(lbl, val, sub);
      kpiGrid.appendChild(div);
    }
  }

  async function loadControls(facId) {
    if (!facId) return;
    const res = await api('GET', `/api/v1/facilities/${encodeURIComponent(facId)}/controls`);
    if (!res.ok) return;
    controlsBody.textContent = '';
    for (const c of res.data.controls) {
      const tr = document.createElement('tr');
      const badgeClass = c.status === 'PASS' ? 'badge-pass' : c.status === 'FAIL' ? 'badge-fail' : 'badge-warn';

      const tdId = document.createElement('td');
      tdId.textContent = c.id + (c.nonWaivable ? ' *' : '');
      const tdDomain = document.createElement('td');
      tdDomain.textContent = c.domain;
      const tdTitle = document.createElement('td');
      tdTitle.textContent = c.title;
      const tdFw = document.createElement('td');
      tdFw.textContent = c.framework;
      const tdStatus = document.createElement('td');
      const sp = document.createElement('span');
      sp.className = `badge ${badgeClass}`;
      sp.textContent = c.status;
      tdStatus.appendChild(sp);

      const tdAct = document.createElement('td');
      const passBtn = document.createElement('button');
      passBtn.className = 'btn btn-emerald';
      passBtn.textContent = 'PASS';
      passBtn.addEventListener('click', async () => {
        await api('PATCH', `/api/v1/facilities/${encodeURIComponent(facId)}/controls/${c.id}`, { status: 'PASS', notes: 'Assessed in Operator Studio' });
        await refreshAll();
      });
      const failBtn = document.createElement('button');
      failBtn.className = 'btn btn-danger btn-ml';
      failBtn.textContent = 'FAIL';
      failBtn.addEventListener('click', async () => {
        await api('PATCH', `/api/v1/facilities/${encodeURIComponent(facId)}/controls/${c.id}`, { status: 'FAIL', notes: 'Flagged in Operator Studio' });
        await refreshAll();
      });
      tdAct.append(passBtn, failBtn);
      tr.append(tdId, tdDomain, tdTitle, tdFw, tdStatus, tdAct);
      controlsBody.appendChild(tr);
    }
  }

  async function refreshAll() {
    const res = await api('GET', '/api/v1/overview');
    if (!res.ok) {
      packOut.textContent = `Auth / API Error (${res.status}): ${JSON.stringify(res.data)}`;
      return;
    }
    currentOverview = res.data;
    renderKpis(currentOverview);
    const prevSelected = facilitySelect.value;
    facilitySelect.textContent = '';
    for (const f of currentOverview.facilities) {
      const opt = document.createElement('option');
      opt.value = f.id;
      opt.textContent = `${f.name} (${f.summary.scorePct}% · ${f.hazardTier})`;
      facilitySelect.appendChild(opt);
    }
    if (prevSelected && currentOverview.facilities.some((f) => f.id === prevSelected)) {
      facilitySelect.value = prevSelected;
    }
    await loadControls(facilitySelect.value);
  }

  function connectSse() {
    if (sseSource) sseSource.close();
    sseSource = new EventSource(`/api/v1/stream?apiKey=${encodeURIComponent(apiKey())}`);
    const onEvt = (evt) => {
      packOut.textContent = `[SSE ${evt.type}] ${evt.data}\n` + packOut.textContent;
    };
    ['safety_gate.evaluated', 'firmware_gate.evaluated', 'rfnbo.verified', 'incident.declared', 'emergency_freeze.changed', 'control.updated'].forEach((name) => {
      sseSource.addEventListener(name, onEvt);
    });
  }

  document.getElementById('refreshBtn').addEventListener('click', refreshAll);
  facilitySelect.addEventListener('change', () => loadControls(facilitySelect.value));

  document.getElementById('freezeBtn').addEventListener('click', async () => {
    const next = !(currentOverview?.emergencyFreeze?.active);
    const res = await api('POST', '/api/v1/emergency-freeze', {
      active: next,
      reason: next ? 'Operator Studio Emergency H2 Plant Freeze' : null,
    });
    packOut.textContent = JSON.stringify(res.data, null, 2);
    await refreshAll();
  });

  document.getElementById('runSafetyGateBtn').addEventListener('click', async () => {
    const fid = facilitySelect.value;
    const res = await api('POST', `/api/v1/facilities/${encodeURIComponent(fid)}/safety-gate`, {
      h2InO2TripPct: Number(document.getElementById('sgH2O2').value),
      o2InH2TripPct: Number(document.getElementById('sgH2O2').value),
      gasCrossoverHardwiredSis: document.getElementById('sgHardwired').checked,
      gasSisSil: Number(document.getElementById('sgSil').value),
      safetyPlcAirGapped: document.getElementById('sgAirGap').checked,
      keySwitchLockedRun: document.getElementById('sgKeyRun').checked,
      controlPlaneAuthenticated: document.getElementById('sgAuthPlane').checked,
      rogueCellularModemPresent: document.getElementById('sgRogueCell').checked,
      atexZone: 'ZONE_1',
      atexCertificateId: document.getElementById('sgAtexCert').value,
      atexGasGroup: document.getElementById('sgGasGroup').value,
      atexTempClass: 'T1',
      h2LeakTripPct: 1.0,
      ventilationInterlocked: document.getElementById('sgVent').checked,
      stackDpInterlock: document.getElementById('sgStackDp').checked,
      autoN2PurgeVerified: document.getElementById('sgStackDp').checked,
      rectifierEmergencyDcDisconnect: document.getElementById('sgStackDp').checked,
      remoteBypassDisabled: document.getElementById('sgStackDp').checked,
      mechanicalPrvVerified: true,
      irdaTamperAbortEnabled: true,
      saeProfile: 'H70-T40',
      maxConfiguredMpa: 82,
      preCoolTempC: -38,
      maxTankTempCutoffC: 80,
      opticalFlameDetectorPresent: true,
    });
    safetyGateOut.textContent = `HTTP ${res.status}\n${JSON.stringify(res.data, null, 2)}`;
    await refreshAll();
  });

  document.getElementById('runRfnboBtn').addEventListener('click', async () => {
    const fid = facilitySelect.value;
    const res = await api('POST', `/api/v1/facilities/${encodeURIComponent(fid)}/rfnbo-batches`, {
      hydrogenKg: Number(document.getElementById('rfH2Kg').value),
      electricityKwh: Number(document.getElementById('rfKwh').value),
      renewableSharePct: Number(document.getElementById('rfRenewPct').value),
      embodiedGPerKg: Number(document.getElementById('rfEmbodied').value),
      gridEmissionFactorGPerKwh: 320,
      hourlyCorrelationVerified: document.getElementById('rfHourly').checked,
      biddingZoneMatched: document.getElementById('rfZone').checked,
      meterCalibrationValid: document.getElementById('rfCal').checked,
      meterSignatureVerified: document.getElementById('rfSig').checked,
    });
    rfnboOut.textContent = `HTTP ${res.status}\n${JSON.stringify(res.data, null, 2)}`;
    await refreshAll();
  });

  document.getElementById('issuePackBtn').addEventListener('click', async () => {
    const fid = facilitySelect.value;
    const res = await api('POST', `/api/v1/facilities/${encodeURIComponent(fid)}/audit-pack`, {});
    packOut.textContent = JSON.stringify(res.data, null, 2);
    await refreshAll();
  });

  document.getElementById('openDossierBtn').addEventListener('click', async () => {
    const fid = facilitySelect.value;
    const res = await fetch(`/api/v1/facilities/${encodeURIComponent(fid)}/dossier.html`, {
      headers: { 'x-api-key': apiKey() },
    });
    const html = await res.text();
    const blob = new Blob([html], { type: 'text/html' });
    window.open(URL.createObjectURL(blob), '_blank', 'noopener');
  });

  document.getElementById('downloadCsvBtn').addEventListener('click', async () => {
    const fid = facilitySelect.value;
    const res = await fetch(`/api/v1/exports/controls.csv?facilityId=${encodeURIComponent(fid)}`, {
      headers: { 'x-api-key': apiKey() },
    });
    const csv = await res.text();
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `h2secforge-controls-${fid}.csv`;
    a.click();
  });

  refreshAll().then(connectSse);
})();
