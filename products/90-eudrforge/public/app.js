'use strict';

(function () {
  const state = {
    apiKey: 'ed_admin_key',
  };

  function el(id) {
    return document.getElementById(id);
  }

  function setBanner(msg) {
    const b = el('statusBanner');
    if (b) b.textContent = msg;
  }

  async function api(method, url, body) {
    const opts = {
      method,
      headers: { 'X-Api-Key': state.apiKey },
    };
    if (body !== undefined) {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(url, opts);
    const text = await res.text();
    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = { raw: text };
    }
    if (!res.ok) {
      throw new Error(`${res.status} ${parsed.code || ''}: ${parsed.error || text}`);
    }
    return parsed;
  }

  function makeCell(text) {
    const td = document.createElement('td');
    td.textContent = String(text ?? '');
    return td;
  }

  function makeBadgeCell(text, tone) {
    const td = document.createElement('td');
    const span = document.createElement('span');
    span.className = `badge badge-${tone}`;
    span.textContent = String(text ?? '');
    td.appendChild(span);
    return td;
  }

  function switchView(viewName) {
    document.querySelectorAll('nav.tabs button').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.view === viewName);
    });
    document.querySelectorAll('section.view').forEach((sec) => {
      sec.classList.toggle('active', sec.id === `view-${viewName}`);
    });
  }

  async function loadOverview() {
    const data = await api('GET', '/api/overview?year=2026');
    const k = data.kpis;
    const grid = el('kpiGrid');
    grid.replaceChildren();
    const cards = [
      ['Customs Readiness', `${k.readinessPct}%`],
      ['Shipments Cleared', `${k.shipmentsPassingGate}/${k.shipmentsTotal}`],
      ['GeoJSON Valid Plots', `${k.geoValidPlots}/${k.plotsTotal}`],
      ['Post-2020 Clear Plots', `${k.deforestationFreePlots}/${k.plotsTotal}`],
      ['Certified TRACES DDS', `${k.ddsCertifiedCount}/${k.ddsTotal}`],
      ['Open Art. 31 Concerns', String(k.openConcernsCount)],
      ['5-Yr Vault Docs', String(k.vaultDocsCount)],
    ];
    for (const [label, value] of cards) {
      const card = document.createElement('div');
      card.className = 'kpi-card';
      const lEl = document.createElement('div');
      lEl.className = 'label';
      lEl.textContent = label;
      const vEl = document.createElement('div');
      vEl.className = 'value';
      vEl.textContent = value;
      card.append(lEl, vEl);
      grid.appendChild(card);
    }

    const tbody = el('overviewGatesBody');
    tbody.replaceChildren();
    for (const g of data.shipmentGates || []) {
      const tr = document.createElement('tr');
      tr.append(
        makeCell(g.shipmentRef),
        makeCell(g.regionCode),
        makeCell(g.commodity),
        makeCell(g.netMassKg),
        makeCell(g.dueDiligencePath),
        makeCell(`${g.riskScore} (${g.riskConclusion})`),
        makeCell(g.tracesReferenceNumber || 'PENDING'),
        makeBadgeCell(g.gateStatus, g.gateStatus === 'PASS' ? 'ok' : 'danger')
      );
      tbody.appendChild(tr);
    }
  }

  async function loadShipments() {
    const data = await api('GET', '/api/shipments?year=2026');
    const tbody = el('shipmentsBody');
    tbody.replaceChildren();
    for (const s of data.shipments || []) {
      const tr = document.createElement('tr');
      tr.append(
        makeCell(s.shipmentRef),
        makeCell(s.regionCode),
        makeCell(`${s.commodity} / ${s.hsCode}`),
        makeCell(s.netMassGrams),
        makeCell(s.riskSummary?.riskScore),
        makeBadgeCell(s.riskSummary?.riskConclusion, s.riskSummary?.riskConclusion === 'NEGLIGIBLE' ? 'ok' : 'warn'),
        makeBadgeCell(s.customsGate?.gateStatus, s.customsGate?.gateStatus === 'PASS' ? 'ok' : 'danger')
      );
      tbody.appendChild(tr);
    }
  }

  async function loadPlots() {
    const data = await api('GET', '/api/plots');
    const tbody = el('plotsBody');
    tbody.replaceChildren();
    for (const p of data.plots || []) {
      const tr = document.createElement('tr');
      const actTd = document.createElement('td');
      if (p.status !== 'CERTIFIED') {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn-secondary';
        btn.textContent = 'Certify EDPL1';
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/plots/${encodeURIComponent(p.id)}/certify`, {});
            setBanner(`Certified plot ${p.plotCode} (EDPL1)`);
            await refreshAll();
          } catch (err) {
            setBanner(`Certify error: ${err.message}`);
          }
        });
        actTd.appendChild(btn);
      } else {
        actTd.textContent = p.certificate?.kid || 'CERTIFIED';
      }
      tr.append(
        makeCell(p.plotCode),
        makeCell(p.name),
        makeCell(`${p.countryCode} / ${p.regionCode}`),
        makeCell(p.commodity),
        makeCell(p.validation?.areaHectaresDisplay),
        makeBadgeCell(p.validation?.valid ? 'VALID' : 'INVALID', p.validation?.valid ? 'ok' : 'danger'),
        makeBadgeCell(p.cutoffEvaluation?.deforestationFree ? 'CLEAR' : 'ALERT', p.cutoffEvaluation?.deforestationFree ? 'ok' : 'danger'),
        makeCell(p.status),
        actTd
      );
      tbody.appendChild(tr);
    }
  }

  async function loadRisksAndConcerns() {
    const [rData, cData] = await Promise.all([api('GET', '/api/risk-assessments'), api('GET', '/api/concerns')]);
    const rBody = el('rmapsBody');
    rBody.replaceChildren();
    for (const r of rData.riskAssessments || []) {
      const tr = document.createElement('tr');
      const actTd = document.createElement('td');
      if (r.status !== 'CERTIFIED') {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn-secondary';
        btn.textContent = 'Certify EDRA1';
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/risk-assessments/${encodeURIComponent(r.id)}/certify`, {});
            setBanner(`Certified RMAP ${r.id} (EDRA1)`);
            await refreshAll();
          } catch (err) {
            setBanner(`RMAP certify error: ${err.message}`);
          }
        });
        actTd.appendChild(btn);
      } else {
        actTd.textContent = 'CERTIFIED';
      }
      tr.append(
        makeCell(r.id),
        makeCell(r.shipmentRef),
        makeCell(r.initialRiskScore),
        makeCell(r.riskConclusion),
        makeCell(r.status),
        actTd
      );
      rBody.appendChild(tr);
    }

    const cBody = el('concernsBody');
    cBody.replaceChildren();
    for (const c of cData.concerns || []) {
      const tr = document.createElement('tr');
      const actTd = document.createElement('td');
      if (c.status === 'OPEN') {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn-secondary';
        btn.textContent = 'Resolve';
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/concerns/${encodeURIComponent(c.id)}/resolve`, {
              resolutionNotes: 'Field audit & Sentinel-2 50cm verification cleared concern',
            });
            setBanner(`Resolved concern ${c.id}`);
            await refreshAll();
          } catch (err) {
            setBanner(`Resolve error: ${err.message}`);
          }
        });
        actTd.appendChild(btn);
      } else {
        actTd.textContent = c.resolvedBy || 'RESOLVED';
      }
      tr.append(
        makeCell(c.id),
        makeCell(c.source),
        makeBadgeCell(c.severity, c.severity === 'HIGH' ? 'danger' : 'warn'),
        makeCell(c.summary),
        makeCell(c.status),
        actTd
      );
      cBody.appendChild(tr);
    }
  }

  async function loadDds() {
    const data = await api('GET', '/api/dds?year=2026');
    const tbody = el('ddsBody');
    tbody.replaceChildren();
    for (const d of data.ddsStatements || []) {
      const tr = document.createElement('tr');
      const actTd = document.createElement('td');
      if (d.status !== 'CERTIFIED') {
        const cBtn = document.createElement('button');
        cBtn.type = 'button';
        cBtn.className = 'btn-secondary';
        cBtn.textContent = 'Certify EDDS1';
        cBtn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/dds/${encodeURIComponent(d.id)}/certify`, {});
            setBanner(`Certified TRACES NT DDS ${d.referenceNumber}`);
            await refreshAll();
          } catch (err) {
            setBanner(`DDS certify error: ${err.message}`);
          }
        });
        actTd.appendChild(cBtn);
      }
      const xBtn = document.createElement('button');
      xBtn.type = 'button';
      xBtn.className = 'btn-secondary';
      xBtn.textContent = 'XML';
      xBtn.addEventListener('click', async () => {
        try {
          const res = await fetch(`/api/dds/${encodeURIComponent(d.id)}/xml`, {
            headers: { 'X-Api-Key': state.apiKey },
          });
          el('ddsXmlOutput').textContent = await res.text();
        } catch (err) {
          setBanner(`XML error: ${err.message}`);
        }
      });
      actTd.appendChild(xBtn);

      tr.append(
        makeCell(d.referenceNumber),
        makeCell(d.verificationNumber),
        makeCell(d.shipmentRef),
        makeCell(d.dueDiligencePath),
        makeCell(d.netMassKg),
        makeBadgeCell(d.status, d.status === 'CERTIFIED' ? 'ok' : 'warn'),
        actTd
      );
      tbody.appendChild(tr);
    }
  }

  async function loadVaultAndGovernance() {
    const [vData, wData] = await Promise.all([api('GET', '/api/vault'), api('GET', '/api/waivers')]);
    const tbody = el('vaultBody');
    tbody.replaceChildren();
    for (const doc of vData.documents || []) {
      const tr = document.createElement('tr');
      tr.append(
        makeCell(doc.id),
        makeCell(doc.title),
        makeCell(doc.regionCode),
        makeBadgeCell(doc.legalHold ? '5-YR HOLD' : 'STANDARD', doc.legalHold ? 'warn' : 'ok'),
        makeCell(doc.retentionUntil?.slice(0, 10)),
        makeCell(doc.shredded ? 'SHREDDED' : 'ENCRYPTED')
      );
      tbody.appendChild(tr);
    }
    el('governanceOutput').textContent = JSON.stringify(
      { activeKekId: vData.activeKekId, regionFreezes: wData.regionFreezes, waivers: wData.waivers },
      null,
      2
    );
  }

  async function loadAudit() {
    const data = await api('GET', '/api/audit');
    el('auditChainBanner').textContent = data.chain.valid
      ? `SHA-256 Audit Chain VALID (${data.chain.count} records | Head: ${data.chain.headHash.slice(0, 16)}...)`
      : `AUDIT TAMPER ALERT at seq ${data.chain.brokenAtSeq}`;
    const tbody = el('auditBody');
    tbody.replaceChildren();
    for (const e of (data.entries || []).slice().reverse().slice(0, 30)) {
      const tr = document.createElement('tr');
      tr.append(
        makeCell(e.seq),
        makeCell(e.timestamp),
        makeCell(e.action),
        makeCell(e.actor),
        makeCell(e.regionCode || '-'),
        makeCell(e.targetId || '-')
      );
      tbody.appendChild(tr);
    }
  }

  async function refreshAll() {
    try {
      await Promise.all([
        loadOverview(),
        loadShipments(),
        loadPlots(),
        loadRisksAndConcerns(),
        loadDds(),
        loadVaultAndGovernance(),
        loadAudit(),
      ]);
      setBanner(`Studio synchronized as ${state.apiKey}`);
    } catch (err) {
      setBanner(`Sync warning: ${err.message}`);
    }
  }

  document.querySelectorAll('nav.tabs button').forEach((btn) => {
    btn.addEventListener('click', () => switchView(btn.dataset.view));
  });

  el('apiKeySelect').addEventListener('change', (ev) => {
    state.apiKey = ev.target.value;
    refreshAll();
  });
  el('btnRefreshAll').addEventListener('click', refreshAll);

  el('btnCheckGate').addEventListener('click', async () => {
    try {
      const ref = el('gateShipmentInput').value.trim();
      const gate = await api('GET', `/api/gate/customs?shipmentRef=${encodeURIComponent(ref)}&year=2026`);
      el('overviewOutput').textContent = JSON.stringify(gate, null, 2);
    } catch (err) {
      el('overviewOutput').textContent = err.message;
    }
  });

  el('btnRunRadar').addEventListener('click', async () => {
    try {
      const sweep = await api('POST', '/api/radar/sweep', { force: true, reportingYear: 2026 });
      el('overviewOutput').textContent = JSON.stringify(sweep, null, 2);
      setBanner(`Posture Radar EDPS1 certified (${sweep.summary.readinessPct}% ready)`);
    } catch (err) {
      el('overviewOutput').textContent = err.message;
    }
  });

  el('btnCreateShipment').addEventListener('click', async () => {
    try {
      const mass = Number(el('shpMassGrams').value);
      const plotId = el('shpPlotId').value.trim();
      const created = await api('POST', '/api/shipments', {
        shipmentRef: el('shpRef').value.trim() || undefined,
        commodity: el('shpCommodity').value,
        hsCode: el('shpHsCode').value.trim(),
        netMassGrams: mass,
        regionCode: el('shpRegion').value.trim(),
        operatorEori: el('shpEori').value.trim(),
        scientificName: el('shpSpecies').value.trim() || undefined,
        plotAllocations: plotId ? [{ plotId, allocatedMassGrams: mass }] : [],
      });
      setBanner(`Registered shipment ${created.shipmentRef}`);
      await refreshAll();
    } catch (err) {
      setBanner(`Shipment error: ${err.message}`);
    }
  });

  el('btnValidateGeoJson').addEventListener('click', async () => {
    try {
      const geom = JSON.parse(el('plotGeoJsonInput').value);
      const res = await api('POST', '/api/plots/validate', {
        geometry: geom,
        commodity: el('plotCommodityInput').value,
      });
      el('plotValidationOutput').textContent = JSON.stringify(res, null, 2);
    } catch (err) {
      el('plotValidationOutput').textContent = err.message;
    }
  });

  el('btnRegisterPlot').addEventListener('click', async () => {
    try {
      const geom = JSON.parse(el('plotGeoJsonInput').value);
      const plot = await api('POST', '/api/plots', {
        plotCode: el('plotCodeInput').value.trim() || undefined,
        name: el('plotNameInput').value.trim() || 'Registered EUDR Parcel',
        exporterId: el('plotExporterInput').value.trim(),
        commodity: el('plotCommodityInput').value,
        countryCode: el('plotCountryInput').value.trim(),
        geometry: geom,
      });
      el('plotValidationOutput').textContent = JSON.stringify(plot.validation, null, 2);
      setBanner(`Registered plot ${plot.plotCode}`);
      await refreshAll();
    } catch (err) {
      el('plotValidationOutput').textContent = err.message;
    }
  });

  el('btnCreateRmap').addEventListener('click', async () => {
    try {
      const r = await api('POST', '/api/risk-assessments', {
        shipmentId: el('rmapShipmentId').value.trim(),
        mitigationActions: [el('rmapActionInput').value.trim()],
        independentAuditRef: el('rmapAuditRef').value.trim(),
      });
      setBanner(`Created RMAP ${r.id}`);
      await refreshAll();
    } catch (err) {
      setBanner(`RMAP error: ${err.message}`);
    }
  });

  el('btnFileConcern').addEventListener('click', async () => {
    try {
      const c = await api('POST', '/api/concerns', {
        shipmentId: el('concernShipmentId').value.trim(),
        source: el('concernSource').value.trim(),
        summary: el('concernSummary').value.trim(),
      });
      setBanner(`Filed Art. 31 concern ${c.id}`);
      await refreshAll();
    } catch (err) {
      setBanner(`Concern error: ${err.message}`);
    }
  });

  el('btnCompileDds').addEventListener('click', async () => {
    try {
      const d = await api('POST', '/api/dds', {
        shipmentId: el('ddsShipmentId').value.trim(),
        eoriNumber: el('ddsEoriInput').value.trim(),
      });
      setBanner(`Compiled TRACES NT DDS ${d.referenceNumber}`);
      await refreshAll();
    } catch (err) {
      setBanner(`DDS error: ${err.message}`);
    }
  });

  el('btnStoreVault').addEventListener('click', async () => {
    try {
      const doc = await api('POST', '/api/vault', {
        exporterId: el('vaultExporterId').value.trim(),
        title: el('vaultTitle').value.trim(),
        content: el('vaultContent').value.trim(),
        legalHold: true,
      });
      setBanner(`Encrypted vault doc ${doc.id}`);
      await refreshAll();
    } catch (err) {
      setBanner(`Vault error: ${err.message}`);
    }
  });

  el('btnRotateKek').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/vault/rotate-kek', {});
      setBanner(`Rotated Vault KEK -> ${res.activeKekId}`);
      await refreshAll();
    } catch (err) {
      setBanner(`KEK rotation error: ${err.message}`);
    }
  });

  el('btnFreezeRegion').addEventListener('click', async () => {
    try {
      await api('POST', '/api/governance/freeze', { regionCode: el('freezeRegion').value.trim(), active: true });
      setBanner(`Froze region ${el('freezeRegion').value.trim()}`);
      await refreshAll();
    } catch (err) {
      setBanner(`Freeze error: ${err.message}`);
    }
  });

  el('btnUnfreezeRegion').addEventListener('click', async () => {
    try {
      await api('POST', '/api/governance/freeze', { regionCode: el('freezeRegion').value.trim(), active: false });
      setBanner(`Unfroze region ${el('freezeRegion').value.trim()}`);
      await refreshAll();
    } catch (err) {
      setBanner(`Unfreeze error: ${err.message}`);
    }
  });

  el('btnCreateInvite').addEventListener('click', async () => {
    try {
      const inv = await api('POST', '/api/portal/invites', { exporterId: el('inviteExporterId').value.trim() });
      el('opsOutput').textContent = JSON.stringify(inv, null, 2);
      setBanner(`Created Exporter Portal Invite ${inv.id}`);
    } catch (err) {
      el('opsOutput').textContent = err.message;
    }
  });

  el('btnRotateJwks').addEventListener('click', async () => {
    try {
      const jwks = await api('POST', '/api/keys/rotate', {});
      el('opsOutput').textContent = JSON.stringify(jwks, null, 2);
      setBanner(`Rotated Ed25519 JWKS (${jwks.keys.length} active keys)`);
    } catch (err) {
      el('opsOutput').textContent = err.message;
    }
  });

  el('btnDownloadShipmentsCsv').addEventListener('click', () => {
    window.open(`/api/exports/shipments.csv?year=2026&apiKey=${encodeURIComponent(state.apiKey)}`, '_blank');
  });
  el('btnDownloadGeoJson').addEventListener('click', () => {
    window.open(`/api/exports/traces.geojson?apiKey=${encodeURIComponent(state.apiKey)}`, '_blank');
  });
  el('btnDownloadAuditHtml').addEventListener('click', () => {
    window.open(`/api/exports/audit-pack.html?year=2026&apiKey=${encodeURIComponent(state.apiKey)}`, '_blank');
  });

  refreshAll();
})();
