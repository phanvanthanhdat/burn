(function () {
  const apiKeyInput = document.getElementById('apiKeyInput');
  const refreshBtn = document.getElementById('refreshBtn');
  const freezeBanner = document.getElementById('freezeBanner');
  const facilitiesList = document.getElementById('facilitiesList');
  const mrvList = document.getElementById('mrvList');
  const safetyGateForm = document.getElementById('safetyGateForm');
  const safetyGateOutput = document.getElementById('safetyGateOutput');
  const validatorForm = document.getElementById('validatorForm');
  const validatorOutput = document.getElementById('validatorOutput');
  const exportFacilitiesBtn = document.getElementById('exportFacilitiesBtn');
  const exportMrvBtn = document.getElementById('exportMrvBtn');
  const openDossierBtn = document.getElementById('openDossierBtn');

  let firstFacilityId = 'fac_gulf_vi_01';

  function getHeaders() {
    return {
      'content-type': 'application/json',
      'x-api-key': apiKeyInput.value.trim(),
    };
  }

  async function loadDashboard() {
    const res = await fetch('/api/v1/dashboard', { headers: getHeaders() });
    if (!res.ok) {
      facilitiesList.textContent = `Auth or server error (HTTP ${res.status})`;
      return;
    }
    const data = await res.json();
    freezeBanner.classList.toggle('hidden', !data.emergencyFreeze?.active);

    document.getElementById('kpiFacilities').textContent = String(data.kpis.facilitiesCount);
    document.getElementById('kpiReadiness').textContent = `${data.kpis.avgReadinessScorePct}%`;
    document.getElementById('kpiTonnes').textContent = `${data.kpis.totalNetSequesteredTonnes} tCO2`;
    document.getElementById('kpi45q').textContent = `$${data.kpis.totalIrs45qCreditUsd}`;
    document.getElementById('kpiVault').textContent = String(data.kpis.sealedVaultCount);
    document.getElementById('kpiAudit').textContent = `${data.kpis.auditChainLength} blk`;

    facilitiesList.innerHTML = '';
    if (data.facilities.length) firstFacilityId = data.facilities[0].id;
    for (const f of data.facilities) {
      const card = document.createElement('div');
      card.className = 'item-card';

      const title = document.createElement('div');
      title.className = 'item-title';
      title.textContent = `${f.name} (${f.country})`;

      const meta = document.createElement('div');
      meta.className = 'item-meta';
      const idLine = f.apiWellNumber
        ? `API Well: ${f.apiWellNumber} • Permit: ${f.epaClassViPermit || 'N/A'} • GHGRP: ${f.epaGhgrpId || 'N/A'}`
        : `EU ETS: ${f.euEtsInstallationId || 'N/A'} • Asset: ${f.ccusAssetId || 'N/A'}`;
      meta.textContent = `${idLine} • MIP: ${f.maxInjectionPressureBar}/${f.fracturePressureBar} bar • Tier: ${f.scope?.hazardTier}`;

      card.append(title, meta);
      facilitiesList.appendChild(card);
    }

    mrvList.innerHTML = '';
    for (const m of data.recentMrvBatches) {
      const card = document.createElement('div');
      card.className = 'item-card';

      const title = document.createElement('div');
      title.className = 'item-title';
      const pill = document.createElement('span');
      pill.className = `pill ${m.integrityStatus === 'VERIFIED_CLEAN' ? 'ok' : 'fail'}`;
      pill.textContent = m.integrityStatus;
      title.append(pill, document.createTextNode(`${m.reportingPeriod} — ${m.massBalance.netSequesteredTonnes} tCO2`));

      const meta = document.createElement('div');
      meta.className = 'item-meta';
      meta.textContent = `IRS 45Q: $${m.valuation.irs45qCreditUsd} • EU ETS: €${m.valuation.euEtsAllowanceEur} • Anomalies: ${(m.anomalies || []).length}`;
      card.append(title, meta);
      mrvList.appendChild(card);
    }
  }

  safetyGateForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(safetyGateForm);
    const payload = {
      facilityId: fd.get('facilityId'),
      fracturePressureBar: Number(fd.get('fracturePressureBar')),
      maxInjectionPressureBar: Number(fd.get('maxInjectionPressureBar')),
      hardWiredPshhEsd: true,
      sisSilLevel: 3,
      sssvHardWiredTrip: true,
      safetyPlcKeySwitch: fd.get('safetyPlcKeySwitch'),
      dataDiodeOrDmzSl: 3,
      rogueCellularOrVpnModemDetected: false,
      directWanSssvOpenAllowed: false,
      annulusPressureBar: Number(fd.get('annulusPressureBar')),
      tubingPressureBar: Number(fd.get('tubingPressureBar')),
      lastMitAgeDays: 90,
      usdwMonitoringActive: true,
      fixedCo2GasDetectorsActive: true,
      co2GasDetectorIdlhTripPpm: 25000,
      moisturePpmv: Number(fd.get('moisturePpmv')),
      blockValveClosureMinutes: 6,
      microseismicArrayActive: true,
      automatedTlpPumpTripWired: true,
      tlpAmberMl: 1.0,
      tlpRedHaltMl: Number(fd.get('tlpRedHaltMl')),
    };
    const res = await fetch('/api/v1/safety-gate/evaluate', {
      method: 'POST',
      headers: getHeaders(),
      body: JSON.stringify(payload),
    });
    const out = await res.json();
    safetyGateOutput.textContent = JSON.stringify({ httpStatus: res.status, ...out }, null, 2);
    loadDashboard();
  });

  validatorForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(validatorForm);
    const payload = Object.fromEntries(fd.entries());
    const res = await fetch('/api/v1/validators/check', {
      method: 'POST',
      headers: getHeaders(),
      body: JSON.stringify(payload),
    });
    const out = await res.json();
    validatorOutput.textContent = JSON.stringify(out, null, 2);
  });

  async function downloadCsv(kind) {
    const res = await fetch(`/api/v1/exports/${kind}.csv`, { headers: getHeaders() });
    const text = await res.text();
    const blob = new Blob([text], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `ccussecforge-${kind}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  }

  exportFacilitiesBtn.addEventListener('click', () => downloadCsv('facilities'));
  exportMrvBtn.addEventListener('click', () => downloadCsv('mrv'));
  openDossierBtn.addEventListener('click', async () => {
    const res = await fetch(`/api/v1/dossier/${encodeURIComponent(firstFacilityId)}`, { headers: getHeaders() });
    const html = await res.text();
    const w = window.open('', '_blank', 'noopener');
    if (w) {
      w.document.open();
      w.document.write(html);
      w.document.close();
    }
  });

  refreshBtn.addEventListener('click', loadDashboard);
  loadDashboard();
})();
