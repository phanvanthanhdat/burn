(function () {
  'use strict';

  const state = {
    apiKey: 'lngsf_admin_demo_key_2026_v1',
    facilities: [],
    selectedFacilityId: '',
    sse: null,
  };

  const $ = (id) => document.getElementById(id);

  function apiHeaders() {
    return {
      'Content-Type': 'application/json',
      'X-API-Key': state.apiKey,
    };
  }

  async function apiFetch(path, options = {}) {
    const res = await fetch(path, {
      ...options,
      headers: { ...apiHeaders(), ...(options.headers || {}) },
    });
    const text = await res.text();
    let json = null;
    try {
      json = JSON.parse(text);
    } catch {
      json = { raw: text };
    }
    return { status: res.status, ok: res.ok, data: json };
  }

  function addFeedItem(label, detail) {
    const feed = $('sseFeed');
    const div = document.createElement('div');
    div.className = 'feed-item';
    div.textContent = `[${new Date().toLocaleTimeString()}] ${label}: ${detail}`;
    feed.prepend(div);
    while (feed.children.length > 20) feed.removeChild(feed.lastChild);
  }

  function connectSse() {
    if (state.sse) state.sse.close();
    const url = `/api/v1/events?apiKey=${encodeURIComponent(state.apiKey)}`;
    const es = new EventSource(url);
    es.addEventListener('connected', () => addFeedItem('SSE', 'Connected'));
    es.addEventListener('gate.safety_plc', (e) => {
      const d = JSON.parse(e.data);
      addFeedItem('SAFETY_GATE', `${d.verdict} (${d.score}%)`);
    });
    es.addEventListener('gate.firmware_ota', (e) => {
      const d = JSON.parse(e.data);
      addFeedItem('FIRMWARE', `${d.version} -> ${d.verdict}`);
    });
    es.addEventListener('telemetry.cryogenic', (e) => {
      const d = JSON.parse(e.data);
      addFeedItem('CRYO', `${d.status} / ${d.rolloverRisk}`);
    });
    es.addEventListener('emergency.freeze', (e) => {
      const d = JSON.parse(e.data);
      addFeedItem('FREEZE', d.active ? 'ACTIVE (451)' : 'LIFTED');
      loadDashboard();
    });
    state.sse = es;
  }

  function renderTable(container, headers, rows) {
    const table = document.createElement('table');
    const thead = document.createElement('thead');
    const trH = document.createElement('tr');
    headers.forEach((h) => {
      const th = document.createElement('th');
      th.textContent = h;
      trH.appendChild(th);
    });
    thead.appendChild(trH);
    table.appendChild(thead);

    const tbody = document.createElement('tbody');
    rows.forEach((r) => {
      const tr = document.createElement('tr');
      r.forEach((cell) => {
        const td = document.createElement('td');
        td.textContent = String(cell ?? '');
        tr.appendChild(td);
      });
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    container.replaceChildren(table);
  }

  async function loadDashboard() {
    const res = await apiFetch('/api/v1/dashboard');
    if (!res.ok) {
      addFeedItem('AUTH', res.data.error || 'Failed to connect');
      return;
    }
    const d = res.data;
    state.facilities = d.facilities || [];
    const freezePill = $('freezePill');
    if (d.globalEmergencyFreeze) {
      freezePill.textContent = 'EMERGENCY FREEZE (451)';
      freezePill.className = 'pill pill-danger';
    } else {
      freezePill.textContent = 'OT NORMAL';
      freezePill.className = 'pill pill-ok';
    }

    const sel = $('facilitySelect');
    const prev = state.selectedFacilityId || state.facilities[0]?.id || '';
    sel.replaceChildren();
    state.facilities.forEach((f) => {
      const opt = document.createElement('option');
      opt.value = f.id;
      opt.textContent = `${f.name} (${f.jurisdiction})`;
      if (f.id === prev) opt.selected = true;
      sel.appendChild(opt);
    });
    state.selectedFacilityId = sel.value;

    const kpis = [
      ['LNG Terminals / FSRUs', d.counts.facilities],
      ['Audit Chain Entries', `${d.auditChain.count} (${d.auditChain.intact ? 'INTACT' : 'BROKEN'})`],
      ['Active Ed25519 KID', d.activeSigningKid],
      ['Vault KEK Version', `v${d.activeKekVersion} (${d.counts.vaultEvidence} items)`],
      ['Safety-PLC Runs', d.counts.safetyGateRuns],
      ['Incidents Logged', d.counts.incidents],
    ];
    const grid = $('kpiGrid');
    grid.replaceChildren();
    kpis.forEach(([label, val]) => {
      const card = document.createElement('div');
      card.className = 'kpi-card';
      const l = document.createElement('div');
      l.className = 'kpi-label';
      l.textContent = label;
      const v = document.createElement('div');
      v.className = 'kpi-val';
      v.textContent = String(val);
      card.append(l, v);
      grid.appendChild(card);
    });

    renderTable(
      $('facilitiesTableWrap'),
      ['Facility', 'Type', 'Jurisdiction', 'Storage (m³)', 'Seveso / Risk Tier', 'Compliance'],
      state.facilities.map((f) => [
        f.name,
        f.facilityType,
        f.jurisdiction,
        f.storageCapacityM3,
        `${f.classification.sevesoTier} / ${f.classification.riskTier}`,
        `${f.complianceScorePct}% (${f.auditRegressionGatePassed ? 'READY' : 'BLOCKED'})`,
      ])
    );

    await Promise.all([loadControls(), loadVault()]);
  }

  async function loadControls() {
    if (!state.selectedFacilityId) return;
    const res = await apiFetch(`/api/v1/controls/${encodeURIComponent(state.selectedFacilityId)}`);
    if (!res.ok) return;
    renderTable(
      $('controlsTableWrap'),
      ['ID', 'Domain', 'Control', 'Standard', 'Policy', 'Status'],
      res.data.controls.map((c) => [
        c.id,
        c.domain,
        c.title,
        c.standard,
        c.waivable ? 'Waivable' : 'NON-WAIVABLE (403)',
        c.effectiveStatus,
      ])
    );
  }

  async function loadVault() {
    const res = await apiFetch('/api/v1/vault/evidence');
    if (!res.ok) return;
    renderTable(
      $('vaultListWrap'),
      ['ID', 'Facility', 'Title', 'KEK', 'Legal Hold', 'Retention Until', 'Status'],
      res.data.evidence.map((e) => [
        e.id,
        e.facilityId,
        e.title,
        `v${e.kekVersion}`,
        e.legalHold ? 'LOCKED' : 'NO',
        e.retentionUntil.slice(0, 10),
        e.shredded ? 'SHREDDED' : 'SEALED',
      ])
    );
  }

  function wireTabs() {
    $('navList').addEventListener('click', (ev) => {
      const btn = ev.target.closest('.nav-btn');
      if (!btn) return;
      document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));
      document.querySelectorAll('.tab-panel').forEach((p) => p.classList.remove('active'));
      btn.classList.add('active');
      const panel = $(`tab-${btn.dataset.tab}`);
      if (panel) panel.classList.add('active');
    });
  }

  function wireActions() {
    $('connectBtn').addEventListener('click', () => {
      state.apiKey = $('apiKeyInput').value.trim();
      connectSse();
      loadDashboard();
    });

    $('refreshBtn').addEventListener('click', loadDashboard);
    $('facilitySelect').addEventListener('change', (e) => {
      state.selectedFacilityId = e.target.value;
      loadControls();
    });

    $('totpBtn').addEventListener('click', async () => {
      const res = await apiFetch('/api/v1/security/totp-preview');
      if (res.ok) {
        $('totpDisplay').textContent = `Current 2FA TOTP: ${res.data.currentCode}`;
        $('freezeTotp').value = res.data.currentCode;
        $('fwTotp').value = res.data.currentCode;
        $('waiverTotp').value = res.data.currentCode;
      }
    });

    $('runSafetyGateBtn').addEventListener('click', async () => {
      const payload = {
        facilityId: state.selectedFacilityId,
        shipShoreLink: {
          waterfrontActive: true,
          hardwiredFiberOrPneumaticSsl: $('sgSslHardwired').checked,
          esd1LiquidClosureSec: Number($('sgEsd1Liq').value),
          esd1VaporClosureSec: 35,
          esd2PercDryBreakEnabled: true,
          esd2PercReleaseSec: Number($('sgEsd2Perc').value),
          wanLoadingArmActuationEnabled: $('sgWanActuation').checked,
        },
        safetyPlc: {
          keySwitchPosition: $('sgKeySwitch').value,
          hardwareDataDiodeOrSl3Dmz: $('sgDataDiode').checked,
          rogueCellularOrVpnModemDetected: $('sgRogueModem').checked,
          directCorporateItRoute: false,
        },
        cryoTank: {
          independentSil2Lshh: $('sgTankLshh').checked,
          dualPressureTransmittersAndPsv: true,
          ltdStratificationProfilerActive: $('sgTankLshh').checked,
          tankRolloverInterlockBypassed: false,
        },
        gasFireSis: {
          hardwiredCh4LelEsd: true,
          ch4AlarmLelPct: 15,
          ch4TripLelPct: Number($('sgCh4Trip').value),
          cryoSpillTroughRtdActive: true,
          cryoSpillTripTempC: -120,
          delugeHighExpFoamArmed: true,
        },
        processInterlocks: {
          compressorAntisurgeOverspeedHardwired: true,
          bahxCooldownRateCPerMin: Number($('sgBahxRate').value),
          bahxMaxStreamDeltaTC: 18,
          hasVaporizer: true,
          vaporizerFreezeProtectionActive: true,
        },
      };
      const res = await apiFetch('/api/v1/gates/safety-plc', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      $('safetyGateOut').textContent = JSON.stringify(res, null, 2);
      loadDashboard();
    });

    $('activateFreezeBtn').addEventListener('click', async () => {
      const res = await apiFetch('/api/v1/emergency-freeze', {
        method: 'POST',
        body: JSON.stringify({
          active: true,
          reason: $('freezeReason').value || 'Cryogenic OT emergency freeze',
          totpCode: $('freezeTotp').value,
        }),
      });
      $('firmwareOut').textContent = JSON.stringify(res, null, 2);
      loadDashboard();
    });

    $('liftFreezeBtn').addEventListener('click', async () => {
      const res = await apiFetch('/api/v1/emergency-freeze', {
        method: 'POST',
        body: JSON.stringify({
          active: false,
          reason: 'Emergency cleared by Safety Officer',
          totpCode: $('freezeTotp').value,
        }),
      });
      $('firmwareOut').textContent = JSON.stringify(res, null, 2);
      loadDashboard();
    });

    $('runFirmwareBtn').addEventListener('click', async () => {
      const payload = {
        facilityId: state.selectedFacilityId,
        firmwareVersion: $('fwVersion').value,
        signatureAlgorithm: $('fwSigAlg').value,
        signatureVerified: true,
        sha256Digest: 'a'.repeat(64),
        sbomFormat: $('fwSbom').value,
        cisaKevCount: 0,
        unmitigatedCriticalCveCount: 0,
        hilEsdPassed: true,
        hilEsdTripMs: Number($('fwHilMs').value),
        canaryPercent: Number($('fwCanary').value),
        maintenanceGate: {
          lngCarrierBerthed: $('fwBerthed').checked,
          loadingArmsDisconnectedAndN2Purged: $('fwPurged').checked,
          trainPressureBarG: Number($('fwPressure').value),
          mechanicalEsdBypassLockedOut: $('fwPurged').checked,
        },
        secondApprover: $('fwApprover').value,
        totpCode: $('fwTotp').value,
      };
      const res = await apiFetch('/api/v1/gates/firmware-ota', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      $('firmwareOut').textContent = JSON.stringify(res, null, 2);
    });

    $('runTelemetryBtn').addEventListener('click', async () => {
      const payload = {
        facilityId: state.selectedFacilityId,
        tankTag: 'TK-101',
        tempTopC: Number($('telTempTop').value),
        tempBottomC: Number($('telTempBot').value),
        densityTopKgM3: Number($('telRhoTop').value),
        densityBottomKgM3: Number($('telRhoBot').value),
        tankPressureMbarG: Number($('telPress').value),
        tankMawpMbarG: 290,
        baselineBorPctPerDay: 0.08,
        actualBorPctPerDay: Number($('telBor').value),
        recentPressureSamplesMbarG: [111.2, 113.0, 114.4, Number($('telPress').value)],
        flareDrePct: Number($('telDre').value),
        bogFlaredKg: 240,
        directVentedCh4Kg: 0,
        cargoOrSendoutVolumeM3: Number($('telVol').value),
        lngPriceUsdPerMmbtu: Number($('telPrice').value),
      };
      const res = await apiFetch('/api/v1/telemetry/cryogenic', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      $('telemetryOut').textContent = JSON.stringify(res, null, 2);
    });

    $('recordIncidentBtn').addEventListener('click', async () => {
      const payload = {
        facilityId: state.selectedFacilityId,
        title: $('incTitle').value,
        severity: $('incSeverity').value,
        outageDays: Number($('incDays').value),
        delayedLngCarriers: Number($('incVessels').value),
        curtailedMmbtuPerDay: Number($('incMmbtu').value),
        globalTurnoverEur: Number($('incTurnover').value),
      };
      const res = await apiFetch('/api/v1/incidents', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      $('incidentOut').textContent = JSON.stringify(res, null, 2);
      loadDashboard();
    });

    $('issueWaiverBtn').addEventListener('click', async () => {
      const res = await apiFetch('/api/v1/waivers', {
        method: 'POST',
        body: JSON.stringify({
          facilityId: state.selectedFacilityId,
          controlId: $('waiverControlId').value.trim(),
          approver: $('waiverApprover').value.trim(),
          totpCode: $('waiverTotp').value.trim(),
          justification: 'Scheduled cryogenic maintenance window',
          compensatingControl: 'Continuous on-site operator monitoring',
        }),
      });
      $('controlsActionOut').textContent = JSON.stringify(res, null, 2);
      loadControls();
    });

    $('sealAuditPackBtn').addEventListener('click', async () => {
      const res = await apiFetch(`/api/v1/audit-pack/${encodeURIComponent(state.selectedFacilityId)}`, {
        method: 'POST',
      });
      $('controlsActionOut').textContent = JSON.stringify(res, null, 2);
    });

    $('sealVaultBtn').addEventListener('click', async () => {
      const res = await apiFetch('/api/v1/vault/evidence', {
        method: 'POST',
        body: JSON.stringify({
          facilityId: state.selectedFacilityId,
          title: $('vaultTitle').value,
          content: $('vaultContent').value,
          category: 'PHMSA_193_EVIDENCE',
          retentionDays: 5479,
        }),
      });
      $('vaultOut').textContent = JSON.stringify(res, null, 2);
      loadVault();
    });

    $('rotateKekBtn').addEventListener('click', async () => {
      const res = await apiFetch('/api/v1/vault/rotate-kek', { method: 'POST' });
      $('vaultOut').textContent = JSON.stringify(res, null, 2);
      loadDashboard();
    });

    $('issuePortalBtn').addEventListener('click', async () => {
      const res = await apiFetch('/api/v1/portal/tokens', {
        method: 'POST',
        body: JSON.stringify({
          facilityId: state.selectedFacilityId,
          authorityName: $('portalAuthority').value,
          pin: $('portalPin').value,
          ttlHours: 72,
        }),
      });
      $('portalOut').textContent = JSON.stringify(res, null, 2);
    });

    $('openDossierBtn').addEventListener('click', async () => {
      const res = await fetch(`/api/v1/export/dossier/${encodeURIComponent(state.selectedFacilityId)}`, {
        headers: { 'X-API-Key': state.apiKey },
      });
      const html = await res.text();
      const blob = new Blob([html], { type: 'text/html' });
      window.open(URL.createObjectURL(blob), '_blank', 'noopener');
    });

    const downloadCsv = async (path, filename) => {
      const res = await fetch(path, { headers: { 'X-API-Key': state.apiKey } });
      const blob = await res.blob();
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = filename;
      a.click();
    };

    $('dlFacilitiesCsvBtn').addEventListener('click', () =>
      downloadCsv('/api/v1/export/csv/facilities', 'lngsecforge-facilities.csv')
    );
    $('dlControlsCsvBtn').addEventListener('click', () =>
      downloadCsv(
        `/api/v1/export/csv/controls?facilityId=${encodeURIComponent(state.selectedFacilityId)}`,
        'lngsecforge-controls.csv'
      )
    );
    $('dlAuditCsvBtn').addEventListener('click', () =>
      downloadCsv('/api/v1/export/csv/audit', 'lngsecforge-audit.csv')
    );
  }

  wireTabs();
  wireActions();
  connectSse();
  loadDashboard();
})();
