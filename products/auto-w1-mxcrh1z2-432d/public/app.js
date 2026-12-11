'use strict';

(function () {
  const apiKeyInput = document.getElementById('apiKeyInput');
  const damSelect = document.getElementById('damSelect');
  const refreshBtn = document.getElementById('refreshBtn');
  const freezeToggleBtn = document.getElementById('freezeToggleBtn');
  const freezeBanner = document.getElementById('freezeBanner');
  const dossierLink = document.getElementById('dossierLink');
  const exportControlsCsvLink = document.getElementById('exportControlsCsvLink');
  const kpiPosture = document.getElementById('kpiPosture');
  const kpiDams = document.getElementById('kpiDams');
  const kpiAudit = document.getElementById('kpiAudit');
  const kpiIncidents = document.getElementById('kpiIncidents');
  const kpiVault = document.getElementById('kpiVault');
  const controlsTableBody = document.getElementById('controlsTableBody');
  const safetyOutput = document.getElementById('safetyOutput');
  const telemetryOutput = document.getElementById('telemetryOutput');
  const sseFeed = document.getElementById('sseFeed');

  let currentFreezeActive = false;

  function headers() {
    return {
      'content-type': 'application/json',
      'x-api-key': apiKeyInput.value.trim(),
      'x-actor': 'hydro-studio-ui',
    };
  }

  async function apiFetch(url, options = {}) {
    const res = await fetch(url, {
      ...options,
      headers: { ...headers(), ...(options.headers || {}) },
    });
    const data = await res.json().catch(() => ({}));
    return { ok: res.ok, status: res.status, data };
  }

  function renderControls(controls) {
    controlsTableBody.textContent = '';
    for (const c of controls) {
      const tr = document.createElement('tr');
      const tdId = document.createElement('td');
      tdId.className = 'mono';
      tdId.textContent = c.id + (c.nonWaivable ? ' *' : '');

      const tdDomain = document.createElement('td');
      tdDomain.textContent = c.domain;

      const tdTitle = document.createElement('td');
      tdTitle.textContent = c.title;

      const tdFw = document.createElement('td');
      tdFw.textContent = c.framework;

      const tdStatus = document.createElement('td');
      const pill = document.createElement('span');
      pill.className =
        'pill ' +
        (c.effectiveStatus === 'PASS'
          ? 'pill-ok'
          : c.effectiveStatus === 'FAIL'
            ? 'pill-danger'
            : 'pill-warn');
      pill.textContent = c.effectiveStatus;
      tdStatus.appendChild(pill);

      tr.append(tdId, tdDomain, tdTitle, tdFw, tdStatus);
      controlsTableBody.appendChild(tr);
    }
  }

  async function syncStudio() {
    const [health, damsRes, incRes, vaultRes] = await Promise.all([
      apiFetch('/api/health'),
      apiFetch('/api/dams'),
      apiFetch('/api/incidents'),
      apiFetch('/api/vault/evidence'),
    ]);

    if (health.ok) {
      currentFreezeActive = Boolean(health.data.emergencyFreeze?.active);
      kpiAudit.textContent = health.data.auditChainValid ? `INTACT (${health.data.auditEntries})` : 'TAMPERED';
      if (currentFreezeActive) {
        freezeBanner.textContent = `EMERGENCY OT FREEZE ACTIVE (HTTP 451): ${health.data.emergencyFreeze.reason || 'All hydro PLC firmware releases locked.'}`;
        freezeBanner.classList.remove('hidden');
      } else {
        freezeBanner.classList.add('hidden');
      }
    }

    if (damsRes.ok) {
      const prev = damSelect.value;
      damSelect.textContent = '';
      for (const d of damsRes.data.dams || []) {
        const opt = document.createElement('option');
        opt.value = d.id;
        opt.textContent = `${d.name} (${d.installedCapacityMw} MW · ${d.jurisdiction})`;
        damSelect.appendChild(opt);
      }
      if (prev && [...damSelect.options].some((o) => o.value === prev)) {
        damSelect.value = prev;
      }
      kpiDams.textContent = String((damsRes.data.dams || []).length);
    }

    if (incRes.ok) {
      kpiIncidents.textContent = String((incRes.data.incidents || []).length);
    }
    if (vaultRes.ok) {
      kpiVault.textContent = String((vaultRes.data.evidence || []).length);
    }

    const activeDamId = damSelect.value;
    if (activeDamId) {
      dossierLink.href = `/api/dams/${encodeURIComponent(activeDamId)}/dossier`;
      exportControlsCsvLink.href = `/api/exports/controls/${encodeURIComponent(activeDamId)}.csv`;
      const postureRes = await apiFetch(`/api/dams/${encodeURIComponent(activeDamId)}/posture`);
      if (postureRes.ok) {
        kpiPosture.textContent = `${postureRes.data.posture.scorePercent}%`;
        renderControls(postureRes.data.posture.controls || []);
      }
    }
  }

  document.getElementById('runSafetyGateBtn').addEventListener('click', async () => {
    const damId = damSelect.value;
    if (!damId) return;
    const payload = {
      gateLocalRemoteKeySwitch: document.getElementById('chkGateKey').checked,
      gateHardwiredDeadmanPermissive: document.getElementById('chkDeadman').checked,
      gateMechanicalLimitSwitch: document.getElementById('chkLimit').checked,
      directWanGateOpenAllowed: document.getElementById('chkWanOpen').checked,
      safetyPlcKeySwitchPosition: document.getElementById('selPlcKey').value,
      otDataDiodeOrDmz: document.getElementById('chkDataDiode').checked,
      iec62443SlLevel: 3,
      rogueCellularOrVendorModemDetected: document.getElementById('chkRogueModem').checked,
      hardwiredOverspeedTrip: document.getElementById('chkOverspeed').checked,
      overspeedTripPercent: 135,
      emergencyWicketGateCloseIndependent: document.getElementById('chkOverspeed').checked,
      governorSilLevel: 3,
      mivHardwiredExcessVelocityTrip: document.getElementById('chkMiv').checked,
      surgeProtectionVerified: document.getElementById('chkMiv').checked,
      pshHardwareModeInterlock: true,
      downstreamWarningSirenHardwired: document.getElementById('chkSiren').checked,
    };
    const res = await apiFetch(`/api/dams/${encodeURIComponent(damId)}/safety-gate`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    safetyOutput.textContent = `HTTP ${res.status}\n` + JSON.stringify(res.data, null, 2);
  });

  document.getElementById('runTelemetryBtn').addEventListener('click', async () => {
    const damId = damSelect.value;
    if (!damId) return;
    const payload = {
      turbineFlowM3s: Number(document.getElementById('telFlow').value),
      grossHeadMeters: Number(document.getElementById('telHead').value),
      reportedPowerKw: Number(document.getElementById('telPower').value),
      piezometerUpliftKpa: Number(document.getElementById('telUplift').value),
      designUpliftLimitKpa: 480,
      weirSeepageLps: Number(document.getElementById('telSeepage').value),
      baselineSeepageLps: 10.5,
      seepageTurbid: document.getElementById('telTurbid').checked,
    };
    const res = await apiFetch(`/api/dams/${encodeURIComponent(damId)}/telemetry`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    telemetryOutput.textContent = `HTTP ${res.status}\n` + JSON.stringify(res.data, null, 2);
  });

  freezeToggleBtn.addEventListener('click', async () => {
    await apiFetch('/api/emergency-freeze', {
      method: 'POST',
      body: JSON.stringify({
        active: !currentFreezeActive,
        reason: 'Operator triggered Global Hydro OT Freeze via Studio UI',
      }),
    });
    await syncStudio();
  });

  refreshBtn.addEventListener('click', syncStudio);
  damSelect.addEventListener('change', syncStudio);

  syncStudio();
  sseFeed.textContent = 'HydroSecForge Control-Room Studio ready.\n';
})();
