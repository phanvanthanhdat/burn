'use strict';

(function initCbamStudio() {
  const apiKeyInput = document.getElementById('apiKeyInput');
  const sseStatus = document.getElementById('sseStatus');

  function getApiKey() {
    return apiKeyInput.value.trim();
  }

  async function apiFetch(path, options = {}) {
    const headers = { ...(options.headers || {}), 'X-API-Key': getApiKey() };
    if (options.body && !headers['Content-Type']) {
      headers['Content-Type'] = 'application/json';
    }
    const res = await fetch(path, { ...options, headers });
    const text = await res.text();
    let data = text;
    try {
      data = JSON.parse(text);
    } catch {
      // non-json response
    }
    if (!res.ok) {
      throw new Error(data?.error || `HTTP ${res.status}`);
    }
    return data;
  }

  function showMsg(elId, payload) {
    const el = document.getElementById(elId);
    el.classList.remove('hidden');
    el.textContent = typeof payload === 'string' ? payload : JSON.stringify(payload, null, 2);
  }

  function makeCell(text) {
    const td = document.createElement('td');
    td.textContent = String(text ?? '');
    return td;
  }

  function makeBadge(text, cls) {
    const span = document.createElement('span');
    span.className = `badge ${cls}`;
    span.textContent = text;
    return span;
  }

  async function loadOverview() {
    const data = await apiFetch('/api/overview');
    const grid = document.getElementById('kpiGrid');
    const kpis = [
      ['Declarants', data.kpis.importerCount],
      ['Verified Mills', `${data.kpis.verifiedInstallationCount}/${data.kpis.installationCount}`],
      ['Chargeable tCO2e', data.kpis.totalChargeableTonnesCo2e],
      ['Certs Held / Req', `${data.kpis.totalCertificatesHeld} / ${data.kpis.totalRequiredCertificates}`],
      ['80% Shortfall Certs', data.kpis.totalQuarterlyShortfallCertificates],
      ['EU ETS Price', `EUR ${(data.weeklyEuEtsPriceEurCents / 100).toFixed(2)}`],
    ];
    grid.replaceChildren(
      ...kpis.map(([label, val]) => {
        const card = document.createElement('div');
        card.className = 'card';
        const l = document.createElement('div');
        l.className = 'kpi-label';
        l.textContent = label;
        const v = document.createElement('div');
        v.className = 'kpi-value';
        v.textContent = String(val);
        card.append(l, v);
        return card;
      })
    );

    const tbody = document.getElementById('gateTableBody');
    tbody.replaceChildren(
      ...data.gateSummaries.map((g) => {
        const tr = document.createElement('tr');
        const tdBadge = document.createElement('td');
        tdBadge.append(makeBadge(g.decision, g.decision === 'PASS' ? 'pass' : 'blocked'));
        tr.append(
          makeCell(g.eori),
          makeCell(g.legalName),
          makeCell(g.memberState),
          makeCell(g.deMinimis.status),
          makeCell(g.holding.ytdRequiredCertificates),
          makeCell(g.holding.required80PctCertificates),
          makeCell(g.holding.certificatesHeld),
          tdBadge
        );
        return tr;
      })
    );
  }

  async function loadImporters() {
    const data = await apiFetch('/api/importers');
    const tbody = document.getElementById('importersTableBody');
    tbody.replaceChildren(
      ...data.importers.map((i) => {
        const tr = document.createElement('tr');
        tr.append(
          makeCell(i.eori),
          makeCell(i.legalName),
          makeCell(i.memberState),
          makeCell(i.regime),
          makeCell(i.authorizedDeclarantStatus),
          makeCell(i.certificatesHeld)
        );
        return tr;
      })
    );
  }

  async function loadInstallations() {
    const data = await apiFetch('/api/installations');
    const tbody = document.getElementById('installationsTableBody');
    tbody.replaceChildren(
      ...data.installations.map((inst) => {
        const tr = document.createElement('tr');
        const actionTd = document.createElement('td');
        if (inst.verificationStatus !== 'VERIFIED') {
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.className = 'secondary';
          btn.textContent = 'Certify (CBIN1)';
          btn.addEventListener('click', async () => {
            try {
              const res = await apiFetch(`/api/installations/${inst.id}/certify`, { method: 'POST', body: '{}' });
              showMsg('installationMsg', res);
              await refreshAll();
            } catch (err) {
              showMsg('installationMsg', err.message);
            }
          });
          actionTd.append(btn);
        } else {
          actionTd.append(makeBadge('CBIN1 SEALED', 'pass'));
        }
        tr.append(
          makeCell(inst.operatorCode),
          makeCell(inst.name),
          makeCell(inst.country),
          makeCell(inst.primaryCnCode),
          makeCell(`${inst.directSeeGPerKg} g/kg`),
          makeCell(inst.verificationStatus),
          actionTd
        );
        return tr;
      })
    );
  }

  async function loadShipments() {
    const data = await apiFetch('/api/shipments');
    const tbody = document.getElementById('shipmentsTableBody');
    tbody.replaceChildren(
      ...data.shipments.map((s) => {
        const tr = document.createElement('tr');
        tr.append(
          makeCell(s.customsMrn),
          makeCell(s.importerEori),
          makeCell(s.cnCode),
          makeCell(s.originCountry),
          makeCell(s.reportingMethod),
          makeCell(s.massKg),
          makeCell(`${s.chargeableSeeGPerKg} g/kg`),
          makeCell(s.netCertificatesRequired)
        );
        return tr;
      })
    );
  }

  async function loadDeclarations() {
    const data = await apiFetch('/api/declarations');
    const tbody = document.getElementById('declarationsTableBody');
    tbody.replaceChildren(
      ...data.declarations.map((d) => {
        const tr = document.createElement('tr');
        const actTd = document.createElement('td');
        if (d.status !== 'CERTIFIED_SURRENDERED') {
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.className = 'secondary';
          btn.textContent = 'Certify (CBDC1)';
          btn.addEventListener('click', async () => {
            try {
              const res = await apiFetch(`/api/declarations/${d.id}/certify`, { method: 'POST', body: '{}' });
              showMsg('certMsg', res);
              await refreshAll();
            } catch (err) {
              showMsg('certMsg', err.message);
            }
          });
          actTd.append(btn);
        } else {
          actTd.append(makeBadge('CBDC1 SEALED', 'pass'));
        }
        tr.append(
          makeCell(d.id),
          makeCell(d.importerEori),
          makeCell(`${d.reportingYear}-${d.quarter}`),
          makeCell(d.totalMassKg),
          makeCell(d.ytdRequiredCertificates),
          makeCell(d.status),
          actTd
        );
        return tr;
      })
    );
  }

  async function loadVault() {
    const data = await apiFetch('/api/vault');
    const tbody = document.getElementById('vaultTableBody');
    tbody.replaceChildren(
      ...data.records.map((r) => {
        const tr = document.createElement('tr');
        tr.append(
          makeCell(r.id),
          makeCell(r.title),
          makeCell(r.memberState),
          makeCell(r.docType),
          makeCell(r.legalHold ? 'LOCKED' : 'NONE'),
          makeCell(r.retainUntil.slice(0, 10))
        );
        return tr;
      })
    );
  }

  async function loadAudit() {
    const data = await apiFetch('/api/audit');
    const summary = document.getElementById('auditSummary');
    summary.textContent = JSON.stringify(
      {
        chainValid: data.verification.valid,
        entriesCount: data.verification.count,
        headHash: data.verification.headHash,
        recentActions: data.entries.slice(-5).map((e) => `${e.seq}. ${e.action} (${e.targetId})`),
      },
      null,
      2
    );
  }

  async function refreshAll() {
    try {
      await Promise.all([
        loadOverview(),
        loadImporters(),
        loadInstallations(),
        loadShipments(),
        loadDeclarations(),
        loadVault(),
        loadAudit(),
      ]);
      sseStatus.textContent = 'Studio Synced';
    } catch (err) {
      sseStatus.textContent = `Error: ${err.message}`;
    }
  }

  document.querySelectorAll('.nav-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));
      document.querySelectorAll('.view-panel').forEach((p) => p.classList.remove('active'));
      btn.classList.add('active');
      const target = document.getElementById(`view-${btn.dataset.view}`);
      if (target) target.classList.add('active');
    });
  });

  document.getElementById('refreshBtn').addEventListener('click', refreshAll);

  document.getElementById('importerForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const res = await apiFetch('/api/importers', {
        method: 'POST',
        body: JSON.stringify({
          eori: document.getElementById('impEori').value,
          legalName: document.getElementById('impName').value,
          memberState: document.getElementById('impState').value,
          regime: document.getElementById('impRegime').value,
        }),
      });
      showMsg('importerMsg', res);
      await refreshAll();
    } catch (err) {
      showMsg('importerMsg', err.message);
    }
  });

  document.getElementById('installationForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const res = await apiFetch('/api/installations', {
        method: 'POST',
        body: JSON.stringify({
          operatorCode: document.getElementById('instCode').value,
          name: document.getElementById('instName').value,
          country: document.getElementById('instCountry').value,
          primaryCnCode: document.getElementById('instCn').value,
          directSeeGPerKg: Number(document.getElementById('instDirect').value),
          indirectSeeGPerKg: Number(document.getElementById('instIndirect').value),
        }),
      });
      showMsg('installationMsg', res);
      await refreshAll();
    } catch (err) {
      showMsg('installationMsg', err.message);
    }
  });

  document.getElementById('shipmentForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const res = await apiFetch('/api/shipments', {
        method: 'POST',
        body: JSON.stringify({
          eori: document.getElementById('shpEori').value,
          customsMrn: document.getElementById('shpMrn').value,
          cnCode: document.getElementById('shpCn').value,
          originCountry: document.getElementById('shpOrigin').value,
          massKg: Number(document.getElementById('shpMass').value),
          reportingMethod: document.getElementById('shpMethod').value,
        }),
      });
      showMsg('shipmentMsg', res);
      await refreshAll();
    } catch (err) {
      showMsg('shipmentMsg', err.message);
    }
  });

  document.getElementById('certBuyForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const res = await apiFetch('/api/certificates/purchase', {
        method: 'POST',
        body: JSON.stringify({
          eori: document.getElementById('buyEori').value,
          quantity: Number(document.getElementById('buyQty').value),
        }),
      });
      showMsg('certMsg', res);
      await refreshAll();
    } catch (err) {
      showMsg('certMsg', err.message);
    }
  });

  document.getElementById('declForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const res = await apiFetch('/api/declarations', {
        method: 'POST',
        body: JSON.stringify({
          eori: document.getElementById('declEori').value,
          periodType: document.getElementById('declType').value,
          quarter: document.getElementById('declQuarter').value,
        }),
      });
      showMsg('certMsg', res);
      await refreshAll();
    } catch (err) {
      showMsg('certMsg', err.message);
    }
  });

  document.getElementById('runRadarBtn').addEventListener('click', async () => {
    try {
      const res = await apiFetch('/api/radar/run', { method: 'POST', body: JSON.stringify({ force: true }) });
      showMsg('govMsg', res);
    } catch (err) {
      showMsg('govMsg', err.message);
    }
  });

  document.getElementById('rotateKekBtn').addEventListener('click', async () => {
    try {
      const res = await apiFetch('/api/vault/rotate-kek', { method: 'POST', body: '{}' });
      showMsg('govMsg', res);
    } catch (err) {
      showMsg('govMsg', err.message);
    }
  });

  document.getElementById('rotateJwksBtn').addEventListener('click', async () => {
    try {
      const res = await apiFetch('/api/keys/rotate', { method: 'POST', body: '{}' });
      showMsg('govMsg', res);
    } catch (err) {
      showMsg('govMsg', err.message);
    }
  });

  async function downloadWithKey(path, filename) {
    try {
      const res = await fetch(path, { headers: { 'X-API-Key': getApiKey() } });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      a.click();
      URL.revokeObjectURL(url);
      showMsg('exportMsg', `Exported ${filename}`);
    } catch (err) {
      showMsg('exportMsg', err.message);
    }
  }

  document.getElementById('expShipmentsBtn').addEventListener('click', () => {
    downloadWithKey('/api/exports/shipments.csv', 'cbamforge-shipments.csv');
  });

  document.getElementById('expJeBtn').addEventListener('click', () => {
    downloadWithKey('/api/exports/journal-entries.csv', 'cbamforge-journal-entries.csv');
  });

  document.getElementById('expHtmlBtn').addEventListener('click', () => {
    downloadWithKey('/api/exports/audit-pack.html', 'cbamforge-audit-pack.html');
  });

  refreshAll();
})();
