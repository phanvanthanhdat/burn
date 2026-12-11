'use strict';

(function () {
  const apiKeyInput = document.getElementById('apiKeyInput');
  const connectBtn = document.getElementById('connectBtn');
  const freezeToggleBtn = document.getElementById('freezeToggleBtn');
  const radarBtn = document.getElementById('radarBtn');
  const verifyAuditBtn = document.getElementById('verifyAuditBtn');
  const validatorForm = document.getElementById('validatorForm');

  let currentFreeze = false;

  async function api(path, options = {}) {
    const res = await fetch(path, {
      ...options,
      headers: {
        'Content-Type': 'application/json',
        'x-api-key': apiKeyInput.value.trim(),
        ...(options.headers || {}),
      },
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error((data && data.error && data.error.message) || `HTTP ${res.status}`);
    }
    return data;
  }

  function escapeText(v) {
    return String(v ?? '');
  }

  async function loadAll() {
    try {
      const [overview, invData, otaData] = await Promise.all([
        api('/api/v1/overview'),
        api('/api/v1/inverters'),
        api('/api/v1/firmware/ota'),
      ]);

      const m = overview.metrics;
      document.getElementById('kpiPlants').textContent = m.plantCount;
      document.getElementById('kpiMw').textContent = `${m.totalAcMw} MW`;
      document.getElementById('kpiBlocked').textContent = m.blockedAssetCount;
      document.getElementById('kpiPki').textContent = m.pkiEndpointCount;
      document.getElementById('kpiCerts').textContent = m.certificateCount;
      document.getElementById('kpiVault').textContent = m.vaultDocumentCount;

      currentFreeze = Boolean(overview.governance && overview.governance.emergencyGridFreeze);
      freezeToggleBtn.textContent = currentFreeze ? 'Grid Freeze: ACTIVE' : 'Grid Freeze: OFF';

      const plantsList = document.getElementById('plantsList');
      plantsList.innerHTML = '';
      for (const r of overview.plantReadiness || []) {
        const card = document.createElement('div');
        card.className = 'item-card';
        const top = document.createElement('div');
        top.className = 'item-top';
        const title = document.createElement('strong');
        title.textContent = r.plantName;
        const badge = document.createElement('span');
        badge.className = `pill ${r.certificationReady ? 'pill-ok' : 'pill-block'}`;
        badge.textContent = r.certificationReady ? `READY (${r.overallScore}%)` : `ACTION (${r.overallScore}%)`;
        top.append(title, badge);

        const meta = document.createElement('div');
        meta.className = 'item-meta';
        meta.textContent = `Controls: ${r.passedControls}/${r.totalControls} | PKI: ${r.pkiMetrics.compliancePct}% | Blocked OT Assets: ${r.blockedInverterCount}`;
        card.append(top, meta);
        plantsList.append(card);
      }

      const tbody = document.getElementById('invertersTbody');
      tbody.innerHTML = '';
      for (const inv of invData.inverters || []) {
        const tr = document.createElement('tr');
        const g = inv.lastGateResult || { decision: 'UNKNOWN', hardBlocks: [] };
        const cols = [
          inv.name,
          inv.assetType,
          inv.oemVendor,
          `${inv.singleCredentialBlastRadiusMw} MW`,
          (inv.sunspecModels || []).join(', '),
          g.decision,
          g.hardBlocks.map((h) => h.code).join(', ') || 'NONE',
        ];
        cols.forEach((val, idx) => {
          const td = document.createElement('td');
          if (idx === 5) {
            const sp = document.createElement('span');
            sp.className = `pill ${val === 'ALLOW' ? 'pill-ok' : 'pill-block'}`;
            sp.textContent = val;
            td.append(sp);
          } else {
            td.textContent = escapeText(val);
          }
          tr.append(td);
        });
        tbody.append(tr);
      }

      const otaList = document.getElementById('otaList');
      otaList.innerHTML = '';
      for (const pkg of otaData.packages || []) {
        const card = document.createElement('div');
        card.className = 'item-card';
        const top = document.createElement('div');
        top.className = 'item-top';
        const title = document.createElement('strong');
        title.textContent = `${pkg.inverterModel} ${pkg.version}`;
        const pill = document.createElement('span');
        pill.className = `pill ${pkg.status === 'APPROVED' ? 'pill-ok' : pkg.status === 'BLOCKED' ? 'pill-block' : 'pill-warn'}`;
        pill.textContent = pkg.status;
        top.append(title, pill);

        const meta = document.createElement('div');
        meta.className = 'item-meta';
        meta.textContent = `Sig: ${pkg.signatureAlgorithm} | Canary: ${pkg.canaryInverterPct}% | Output: ${pkg.currentPlantOutputPct}% | HIL: ${pkg.hilRideThroughPassed ? 'PASS' : 'FAIL'}`;
        card.append(top, meta);
        otaList.append(card);
      }
    } catch (err) {
      document.getElementById('auditOut').textContent = `Error: ${err.message}`;
    }
  }

  connectBtn.addEventListener('click', loadAll);

  freezeToggleBtn.addEventListener('click', async () => {
    try {
      await api('/api/v1/governance/freeze', {
        method: 'POST',
        body: JSON.stringify({
          active: !currentFreeze,
          reason: !currentFreeze ? 'Operator activated ISO/TSO Emergency Grid Freeze' : 'Emergency freeze cleared',
        }),
      });
      await loadAll();
    } catch (err) {
      document.getElementById('auditOut').textContent = `Freeze error: ${err.message}`;
    }
  });

  radarBtn.addEventListener('click', async () => {
    try {
      const sweep = await api('/api/v1/radar/sweep', { method: 'POST', body: '{}' });
      document.getElementById('auditOut').textContent = JSON.stringify(sweep, null, 2);
    } catch (err) {
      document.getElementById('auditOut').textContent = `Radar error: ${err.message}`;
    }
  });

  verifyAuditBtn.addEventListener('click', async () => {
    try {
      const res = await api('/api/v1/audit/verify');
      document.getElementById('auditOut').textContent = JSON.stringify(
        { valid: res.valid, checked: res.checked, headHash: res.headHash },
        null,
        2
      );
    } catch (err) {
      document.getElementById('auditOut').textContent = `Audit verify error: ${err.message}`;
    }
  });

  validatorForm.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const models = document
        .getElementById('valSunspec')
        .value.split(',')
        .map((s) => Number(s.trim()))
        .filter((n) => Number.isFinite(n));
      const res = await api('/api/v1/validators/solar-ids', {
        method: 'POST',
        body: JSON.stringify({
          eiaPlantCode: document.getElementById('valEia').value,
          nercNcrId: document.getElementById('valNcr').value,
          lfdi: document.getElementById('valLfdi').value,
          sunspecModels: models,
        }),
      });
      document.getElementById('validatorOut').textContent = JSON.stringify(res, null, 2);
    } catch (err) {
      document.getElementById('validatorOut').textContent = `Validation error: ${err.message}`;
    }
  });

  loadAll();
})();
