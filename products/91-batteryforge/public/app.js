'use strict';

(function () {
  const apiKeySelect = document.getElementById('apiKeySelect');
  const statusLine = document.getElementById('statusLine');
  const viewTitle = document.getElementById('viewTitle');
  const navButtons = Array.from(document.querySelectorAll('.nav-btn'));
  const panels = Array.from(document.querySelectorAll('.view-panel'));

  function getApiKey() {
    return apiKeySelect.value;
  }

  async function apiFetch(route, options = {}) {
    const headers = Object.assign({ 'X-Api-Key': getApiKey() }, options.headers || {});
    if (options.body && typeof options.body === 'object') {
      headers['Content-Type'] = 'application/json';
      options.body = JSON.stringify(options.body);
    }
    const res = await fetch(route, Object.assign({}, options, { headers }));
    const text = await res.text();
    let parsed = null;
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = { raw: text };
    }
    if (!res.ok) {
      throw new Error(parsed.error || `HTTP ${res.status}`);
    }
    return parsed;
  }

  function clearEl(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function makeCell(text) {
    const td = document.createElement('td');
    td.textContent = String(text ?? '');
    return td;
  }

  function makeBadge(text, ok) {
    const span = document.createElement('span');
    span.className = ok ? 'badge badge-pass' : 'badge badge-block';
    span.textContent = text;
    return span;
  }

  function setStatus(msg) {
    statusLine.textContent = msg;
  }

  async function loadAll() {
    try {
      const [overview, batRes, carbonRes, recRes, r71Res, passRes, vaultRes, auditRes] = await Promise.all([
        apiFetch('/api/overview?year=2026'),
        apiFetch('/api/batteries?year=2026'),
        apiFetch('/api/carbon'),
        apiFetch('/api/recycled'),
        apiFetch('/api/recycling'),
        apiFetch('/api/passports'),
        apiFetch('/api/vault'),
        apiFetch('/api/audit'),
      ]);
      renderOverview(overview);
      renderBatteries(batRes.batteries || []);
      renderCarbon(carbonRes.declarations || []);
      renderRecycled(recRes.declarations || [], r71Res.reports || []);
      renderPassports(passRes.passports || []);
      renderVault(vaultRes);
      renderAudit(auditRes);
      setStatus(`Synced EU 2023/1542 portfolio (${overview.kpis.marketGatePassed}/${overview.kpis.totalBatteries} PASS)`);
    } catch (err) {
      setStatus(`Error: ${err.message}`);
    }
  }

  function renderOverview(overview) {
    const grid = document.getElementById('kpiGrid');
    clearEl(grid);
    const items = [
      ['Total Batteries', overview.kpis.totalBatteries],
      ['EU Market Gate PASS', overview.kpis.marketGatePassed],
      ['Blocked Models', overview.kpis.marketGateBlocked],
      ['Compliance Rate', `${overview.kpis.complianceRatePct}%`],
      ['Certified Passports', overview.kpis.certifiedPassports],
      ['Art. 71 Recycling OK', `${overview.kpis.recyclingReportsCompliant}/${overview.kpis.recyclingReportsTotal}`],
    ];
    for (const [label, val] of items) {
      const card = document.createElement('div');
      card.className = 'kpi-card';
      const l = document.createElement('div');
      l.className = 'kpi-label';
      l.textContent = label;
      const v = document.createElement('div');
      v.className = 'kpi-value';
      v.textContent = String(val);
      card.appendChild(l);
      card.appendChild(v);
      grid.appendChild(card);
    }

    const tbody = document.getElementById('overviewGateBody');
    clearEl(tbody);
    for (const g of overview.gates || []) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(g.ubi));
      tr.appendChild(makeCell(g.modelName));
      tr.appendChild(makeCell(`${g.category} / ${g.chemistry}`));
      tr.appendChild(makeCell(g.carbonClass ? `${g.carbonClass} (${g.intensityKgPerKwh})` : 'N/A'));
      tr.appendChild(makeCell(g.passportStatus));
      const gateTd = document.createElement('td');
      gateTd.appendChild(makeBadge(g.gateStatus, g.gateStatus === 'PASS'));
      tr.appendChild(gateTd);
      tr.appendChild(makeCell((g.blockers || []).map((b) => b.code).join(', ') || 'NONE'));
      tbody.appendChild(tr);
    }
  }

  function renderBatteries(list) {
    const tbody = document.getElementById('batteriesTableBody');
    clearEl(tbody);
    for (const b of list) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(b.ubi));
      tr.appendChild(makeCell(b.modelName));
      tr.appendChild(makeCell(`${b.category} (${b.chemistry})`));
      tr.appendChild(makeCell(`${b.ratedCapacityKwh} kWh`));
      tr.appendChild(makeCell(`${(b.bmsTelemetry.sohBps / 100).toFixed(1)}%`));
      tr.appendChild(makeCell(b.bmsTelemetry.status));
      tr.appendChild(makeCell(b.gs1DigitalLink));
      tbody.appendChild(tr);
    }
  }

  function renderCarbon(list) {
    const tbody = document.getElementById('carbonTableBody');
    clearEl(tbody);
    for (const d of list) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(d.id));
      tr.appendChild(makeCell(d.ubi));
      tr.appendChild(makeCell(d.intensityKgPerKwh));
      tr.appendChild(makeCell(d.performanceClass));
      tr.appendChild(makeCell(d.compliant ? 'YES' : 'NO'));
      tr.appendChild(makeCell(d.status));
      const act = document.createElement('td');
      if (d.status !== 'CERTIFIED' && d.compliant) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn';
        btn.textContent = 'Certify (BPCF1)';
        btn.addEventListener('click', async () => {
          try {
            await apiFetch(`/api/carbon/${encodeURIComponent(d.id)}/certify`, { method: 'POST', body: {} });
            await loadAll();
          } catch (err) {
            setStatus(`Certify failed: ${err.message}`);
          }
        });
        act.appendChild(btn);
      } else {
        act.textContent = d.status;
      }
      tr.appendChild(act);
      tbody.appendChild(tr);
    }
  }

  function renderRecycled(list, reports) {
    const tbody = document.getElementById('recycledTableBody');
    clearEl(tbody);
    for (const d of list) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(d.id));
      tr.appendChild(makeCell(d.ubi));
      tr.appendChild(makeCell(d.phase));
      tr.appendChild(makeCell(d.metals.cobalt.present ? `${d.metals.cobalt.sharePct}%` : 'N/A'));
      tr.appendChild(makeCell(d.metals.lithium.present ? `${d.metals.lithium.sharePct}%` : 'N/A'));
      tr.appendChild(makeCell(d.metals.nickel.present ? `${d.metals.nickel.sharePct}%` : 'N/A'));
      tr.appendChild(makeCell(d.status));
      const act = document.createElement('td');
      if (d.status !== 'CERTIFIED' && d.compliant) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn';
        btn.textContent = 'Certify (BPRC1)';
        btn.addEventListener('click', async () => {
          try {
            await apiFetch(`/api/recycled/${encodeURIComponent(d.id)}/certify`, { method: 'POST', body: {} });
            await loadAll();
          } catch (err) {
            setStatus(`Certify failed: ${err.message}`);
          }
        });
        act.appendChild(btn);
      } else {
        act.textContent = d.status;
      }
      tr.appendChild(act);
      tbody.appendChild(tr);
    }

    const rBody = document.getElementById('recyclingTableBody');
    clearEl(rBody);
    for (const r of reports) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(r.id));
      tr.appendChild(makeCell(r.wasteChemistry));
      tr.appendChild(makeCell(r.targetYear));
      tr.appendChild(makeCell(`${r.efficiencyPct}%`));
      tr.appendChild(makeCell(r.compliant ? 'YES' : 'NO'));
      tr.appendChild(makeCell(r.facilityPermit));
      rBody.appendChild(tr);
    }
  }

  function renderPassports(list) {
    const tbody = document.getElementById('passportsTableBody');
    clearEl(tbody);
    for (const p of list) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(p.id));
      tr.appendChild(makeCell(p.ubi));
      tr.appendChild(makeCell(p.euDocReference));
      tr.appendChild(makeCell(p.status));
      const act = document.createElement('td');
      const inspectBtn = document.createElement('button');
      inspectBtn.type = 'button';
      inspectBtn.className = 'btn';
      inspectBtn.textContent = 'Preview Tier-1 QR';
      inspectBtn.addEventListener('click', () => loadQrPreview(p.ubi));
      act.appendChild(inspectBtn);

      if (p.status !== 'CERTIFIED') {
        const certBtn = document.createElement('button');
        certBtn.type = 'button';
        certBtn.className = 'btn btn-primary';
        certBtn.textContent = 'Seal (BPDP1)';
        certBtn.addEventListener('click', async () => {
          try {
            await apiFetch(`/api/passports/${encodeURIComponent(p.id)}/certify`, { method: 'POST', body: {} });
            await loadAll();
          } catch (err) {
            setStatus(`Seal failed: ${err.message}`);
          }
        });
        act.appendChild(certBtn);
      }
      tr.appendChild(act);
      tbody.appendChild(tr);
    }
  }

  async function loadQrPreview(ubi) {
    const box = document.getElementById('qrPreviewBox');
    clearEl(box);
    try {
      const res = await fetch(`/api/public/passports/${encodeURIComponent(ubi)}`);
      const pubData = await res.json();
      const img = document.createElement('img');
      img.src = `/api/public/qr/${encodeURIComponent(ubi)}`;
      img.alt = `GS1 QR for ${ubi}`;
      img.width = 180;
      img.height = 180;
      const pre = document.createElement('pre');
      pre.textContent = JSON.stringify(pubData, null, 2);
      box.appendChild(img);
      box.appendChild(pre);
    } catch (err) {
      box.textContent = `Preview error: ${err.message}`;
    }
  }

  function renderVault(vaultRes) {
    const tbody = document.getElementById('vaultTableBody');
    clearEl(tbody);
    for (const d of vaultRes.documents || []) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(d.id));
      tr.appendChild(makeCell(d.title));
      tr.appendChild(makeCell(d.docType));
      tr.appendChild(makeCell(d.regionCode));
      tr.appendChild(makeCell(d.legalHold ? 'LOCKED (10-Yr)' : 'NO'));
      tr.appendChild(makeCell(d.shredded ? 'SHREDDED' : 'ACTIVE'));
      tbody.appendChild(tr);
    }
  }

  function renderAudit(auditRes) {
    const summary = document.getElementById('auditSummary');
    const v = auditRes.verification || {};
    summary.textContent = `Audit Chain Integrity: ${v.valid ? 'VERIFIED' : 'BROKEN'} (${v.count || 0} records)`;
    const tbody = document.getElementById('auditTableBody');
    clearEl(tbody);
    for (const e of (auditRes.entries || []).slice().reverse().slice(0, 25)) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(e.seq));
      tr.appendChild(makeCell(e.timestamp));
      tr.appendChild(makeCell(e.action));
      tr.appendChild(makeCell(e.actor));
      tr.appendChild(makeCell(e.targetId || '-'));
      tbody.appendChild(tr);
    }
  }

  navButtons.forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = btn.dataset.view;
      navButtons.forEach((b) => b.classList.toggle('active', b === btn));
      panels.forEach((p) => p.classList.toggle('active', p.id === `view-${target}`));
      viewTitle.textContent = btn.textContent;
    });
  });

  apiKeySelect.addEventListener('change', loadAll);
  document.getElementById('btnRefresh').addEventListener('click', loadAll);

  document.getElementById('btnRadarSweep').addEventListener('click', async () => {
    try {
      const sweep = await apiFetch('/api/radar/sweep', { method: 'POST', body: { reportingYear: 2026 } });
      setStatus(`Posture Radar sealed (${sweep.passedCount}/${sweep.totalBatteries} PASS)`);
      await loadAll();
    } catch (err) {
      setStatus(`Radar error: ${err.message}`);
    }
  });

  document.getElementById('batteryForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    const payload = Object.fromEntries(fd.entries());
    payload.ratedCapacityWh = Number(payload.ratedCapacityWh);
    try {
      await apiFetch('/api/batteries', { method: 'POST', body: payload });
      setStatus(`Registered battery ${payload.ubi}`);
      await loadAll();
    } catch (err) {
      setStatus(`Registration error: ${err.message}`);
    }
  });

  document.getElementById('btnRotateKek').addEventListener('click', async () => {
    try {
      const res = await apiFetch('/api/vault/rotate-kek', { method: 'POST', body: {} });
      setStatus(`Vault KEK rotated -> ${res.activeKekId}`);
      await loadAll();
    } catch (err) {
      setStatus(`KEK rotate failed: ${err.message}`);
    }
  });

  document.getElementById('btnRotateJwks').addEventListener('click', async () => {
    try {
      const res = await apiFetch('/api/keys/rotate', { method: 'POST', body: {} });
      setStatus(`Ed25519 JWKS rotated (${res.keys.length} active keys)`);
      await loadAll();
    } catch (err) {
      setStatus(`JWKS rotate failed: ${err.message}`);
    }
  });

  document.getElementById('btnExportCsv').addEventListener('click', async () => {
    const res = await fetch('/api/exports/passports.csv', { headers: { 'X-Api-Key': getApiKey() } });
    const blob = await res.blob();
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = 'batteryforge-passports.csv';
    link.click();
  });

  document.getElementById('btnExportDoc').addEventListener('click', async () => {
    const res = await fetch('/api/exports/eu-doc.html?year=2026', { headers: { 'X-Api-Key': getApiKey() } });
    const html = await res.text();
    const blob = new Blob([html], { type: 'text/html' });
    window.open(URL.createObjectURL(blob), '_blank', 'noopener');
  });

  loadAll();
})();
