'use strict';

(function () {
  const state = {
    apiKey: 'tf_adm_demo_master_key_0001',
    importerFilter: '',
    actor: null,
    sse: null,
  };

  const VIEW_TITLES = {
    overview: 'Global Trade Compliance Command Overview',
    classifier: 'Deterministic HS / HTS Classifier & SKU Registry',
    origin: 'FTA Rules-of-Origin & RVC Qualification Studio (TFCO1)',
    landed: 'Landed-Cost Duty, Section 301/232 & EU CBAM Simulator (TFLC1)',
    governance: 'Customs Clearance Gate, Waivers (TFWA1) & Posture Radar (TFPS1)',
    vault: '5-Year CBP 19 CFR §163 AES-256-GCM Vault & Broker Desk',
    security: 'Dual-Secret Webhooks, Ed25519 JWKS Keys & SHA-256 Audit Chain',
  };

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clearEl(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function fmtUsd(cents) {
    const n = Number(cents || 0) / 100;
    return `$${n.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
  }

  function fmtPct(bps) {
    return `${(Number(bps || 0) / 100).toFixed(2)}%`;
  }

  function statusBadge(text) {
    const t = String(text || '');
    let cls = 'badge badge-info';
    if (['APPROVED', 'CERTIFIED', 'ALLOW', 'ANSWERED'].includes(t)) cls = 'badge badge-ok';
    else if (['PENDING_REVIEW', 'PENDING_CERTIFICATION', 'PENDING_APPROVAL', 'OPEN'].includes(t)) cls = 'badge badge-warn';
    else if (['BLOCK', 'REJECTED_NOT_QUALIFYING', 'FAILED'].includes(t)) cls = 'badge badge-danger';
    return el('span', cls, t);
  }

  function showToast(msg, isError) {
    const toast = document.getElementById('toast');
    toast.textContent = msg;
    toast.className = isError ? 'toast visible error' : 'toast visible';
    setTimeout(() => {
      toast.className = 'toast';
    }, 3600);
  }

  async function api(method, path, body) {
    const headers = { Authorization: `Bearer ${state.apiKey}` };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(path, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let json = null;
    try {
      json = JSON.parse(text);
    } catch {
      json = { raw: text };
    }
    if (!res.ok) {
      throw new Error((json && json.error) || `HTTP ${res.status}`);
    }
    return json;
  }

  async function downloadWithAuth(path, filename) {
    const res = await fetch(path, { headers: { Authorization: `Bearer ${state.apiKey}` } });
    if (!res.ok) throw new Error(`Export failed: HTTP ${res.status}`);
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  function qsImporter() {
    return state.importerFilter ? `?importerId=${encodeURIComponent(state.importerFilter)}` : '';
  }

  function connectSse() {
    if (state.sse) {
      state.sse.close();
      state.sse = null;
    }
    const badge = document.getElementById('sseBadge');
    badge.textContent = 'SSE: Connecting';
    const es = new EventSource(`/api/events?apiKey=${encodeURIComponent(state.apiKey)}`);
    es.addEventListener('connected', () => {
      badge.textContent = 'SSE: Live';
      badge.className = 'badge badge-ok';
    });
    es.onerror = () => {
      badge.textContent = 'SSE: Reconnecting';
      badge.className = 'badge badge-warn';
    };
    state.sse = es;
  }

  async function loadAll() {
    try {
      const me = await api('GET', '/api/me');
      state.actor = me;
      document.getElementById('actorBadge').textContent = `${me.role}: ${me.name}`;

      const [summary, impRes, skuRes, certRes, shpRes, waiverRes, vaultRes, queryRes, auditRes] = await Promise.all([
        api('GET', `/api/portfolio/summary${qsImporter()}`),
        api('GET', '/api/importers'),
        api('GET', `/api/skus${qsImporter()}`),
        api('GET', `/api/origin/certificates${qsImporter()}`),
        api('GET', `/api/shipments${qsImporter()}`),
        api('GET', '/api/waivers'),
        api('GET', `/api/vault/artifacts${qsImporter()}`),
        api('GET', '/api/broker/queries'),
        api('GET', '/api/audit?limit=40'),
      ]);

      renderFreezeBadge(summary.auditFreezeActive);
      renderImporterSelect(impRes.importers || []);
      renderOverview(summary, impRes.importers || []);
      renderSkus(skuRes.skus || []);
      renderOriginCerts(certRes.certificates || []);
      renderShipments(shpRes.shipments || []);
      renderWaivers(waiverRes.waivers || []);
      renderVault(vaultRes);
      renderBrokerQueries(queryRes.queries || []);
      renderAudit(auditRes);

      if (['ADMIN', 'TRADE_OFFICER'].includes(me.role)) {
        const whRes = await api('GET', '/api/webhooks');
        renderWebhooks(whRes.webhooks || []);
      } else {
        clearEl(document.getElementById('webhooksTableBody'));
      }
    } catch (err) {
      showToast(err.message, true);
    }
  }

  function renderFreezeBadge(active) {
    const badge = document.getElementById('freezeBadge');
    badge.textContent = active ? 'Audit Freeze: ACTIVE (423)' : 'Audit Freeze: OFF';
    badge.className = active ? 'badge badge-danger' : 'badge badge-ok';
  }

  function renderImporterSelect(importers) {
    const sel = document.getElementById('importerFilter');
    const prev = state.importerFilter;
    clearEl(sel);
    const allOpt = el('option', null, 'All Accessible Importers');
    allOpt.value = '';
    sel.appendChild(allOpt);
    for (const imp of importers) {
      const opt = el('option', null, `${imp.id} (${imp.country})`);
      opt.value = imp.id;
      sel.appendChild(opt);
    }
    sel.value = prev;
  }

  function renderOverview(summary, importers) {
    const kpiWrap = document.getElementById('overviewKpis');
    clearEl(kpiWrap);
    const cards = [
      ['Readiness Score', `${summary.readinessScore} / 100`, `${summary.approvedSkus} approved / ${summary.pendingSkus} pending SKUs`],
      ['FTA Duty Savings', fmtUsd(summary.totalFtaSavingsCents), `${summary.certifiedOriginCerts} TFCO1 origin certs`],
      ['Total Duty Exposure', fmtUsd(summary.totalDutyExposureCents), `${summary.certifiedShipments}/${summary.totalShipments} entries certified`],
      ['EU CBAM Liability', fmtUsd(summary.totalCbamLiabilityCents), 'Embedded carbon border surcharge'],
      ['Circumvention Alerts', String(summary.circumventionAlerts), 'Sec 301 CN BOM >= 60% radar'],
      ['5-Yr CBP Vault', String(summary.vaultRecordsCount), `${summary.openBrokerQueries} open broker queries`],
    ];
    for (const [label, value, sub] of cards) {
      const c = el('div', 'kpi-card');
      c.append(el('div', 'kpi-label', label), el('div', 'kpi-value', value), el('div', 'kpi-sub', sub));
      kpiWrap.appendChild(c);
    }

    const tbody = document.getElementById('importersTableBody');
    clearEl(tbody);
    for (const imp of importers) {
      const tr = el('tr');
      tr.append(
        el('td', 'mono', imp.id),
        el('td', null, imp.name),
        el('td', null, imp.country),
        el('td', 'mono', imp.iorNumber || imp.eori || '-'),
        el('td', 'mono', imp.bondType || '-')
      );
      tbody.appendChild(tr);
    }
  }

  function renderSkus(skus) {
    const tbody = document.getElementById('skusTableBody');
    clearEl(tbody);
    for (const s of skus) {
      const tr = el('tr');
      const actTd = el('td');
      if (s.status !== 'APPROVED') {
        const btn = el('button', 'btn btn-ok btn-sm', 'Approve');
        btn.type = 'button';
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/skus/${encodeURIComponent(s.id)}/approve`, { notes: 'Approved via TariffForge Studio' });
            showToast(`SKU ${s.skuCode} approved`);
            await loadAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        actTd.appendChild(btn);
      } else {
        actTd.appendChild(el('span', 'mono', s.approvedBy || 'Verified'));
      }
      tr.append(
        el('td', 'mono', s.skuCode),
        el('td', null, s.productName),
        el('td', 'mono', s.hsCode),
        el('td', null, s.originCountry),
        el('td', null, fmtPct(s.mfnDutyBps)),
        el('td', null, fmtPct(s.usSection301Bps)),
        el('td', null, s.cbamScope ? 'CBAM' : 'No'),
        el('td', null, (s.pgaFlags || []).join(', ') || 'None'),
        (() => {
          const td = el('td');
          td.appendChild(statusBadge(s.status));
          return td;
        })(),
        actTd
      );
      tbody.appendChild(tr);
    }
  }

  function renderOriginCerts(certs) {
    const tbody = document.getElementById('originCertsTableBody');
    clearEl(tbody);
    for (const c of certs) {
      const tr = el('tr');
      const actTd = el('td');
      if (c.status === 'PENDING_CERTIFICATION') {
        const btn = el('button', 'btn btn-ok btn-sm', 'Certify TFCO1');
        btn.type = 'button';
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/origin/certificates/${encodeURIComponent(c.id)}/certify`, { notes: 'Signed TFCO1' });
            showToast(`Origin certificate ${c.id} signed (TFCO1)`);
            await loadAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        actTd.appendChild(btn);
      } else {
        actTd.appendChild(el('span', 'mono', (c.certificate && c.certificate.kid) || '-'));
      }
      tr.append(
        el('td', 'mono', c.id),
        el('td', 'mono', c.skuCode),
        el('td', null, c.ftaCode),
        el('td', null, `${c.exportCountry} -> ${c.importCountry}`),
        el('td', 'mono', `${c.evaluation.selectedRvcBps} / ${c.evaluation.requiredRvcBps}`),
        el('td', null, c.evaluation.circumventionFlag ? 'ALERT (>=60% CN)' : 'Clean'),
        (() => {
          const td = el('td');
          td.appendChild(statusBadge(c.status));
          return td;
        })(),
        actTd
      );
      tbody.appendChild(tr);
    }
  }

  function renderShipments(shipments) {
    const tbody = document.getElementById('shipmentsTableBody');
    clearEl(tbody);
    for (const s of shipments) {
      const b = (s.simulation && s.simulation.breakdownCents) || {};
      const tr = el('tr');
      const actTd = el('td');
      if (s.status !== 'CERTIFIED') {
        const btn = el('button', 'btn btn-ok btn-sm', 'Certify TFLC1');
        btn.type = 'button';
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/shipments/${encodeURIComponent(s.id)}/certify`, { notes: 'Certified TFLC1' });
            showToast(`Shipment ${s.entryNumber} certified (TFLC1)`);
            await loadAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        actTd.appendChild(btn);
      } else {
        actTd.appendChild(el('span', 'mono', (s.certificate && s.certificate.kid) || 'TFLC1'));
      }
      tr.append(
        el('td', 'mono', s.entryNumber),
        el('td', 'mono', s.skuCode || '-'),
        el('td', null, `${s.originCountry} -> ${s.destCountry}`),
        el('td', null, fmtUsd(b.totalDutyCents)),
        el('td', null, fmtUsd(b.cbamCents)),
        el('td', null, fmtUsd(b.totalLandedCostCents)),
        (() => {
          const td = el('td');
          td.appendChild(statusBadge(s.status));
          return td;
        })(),
        actTd
      );
      tbody.appendChild(tr);
    }
  }

  function renderWaivers(waivers) {
    const tbody = document.getElementById('waiversTableBody');
    clearEl(tbody);
    for (const w of waivers) {
      const tr = el('tr');
      const actTd = el('td');
      if (w.status === 'PENDING_APPROVAL') {
        const btn = el('button', 'btn btn-ok btn-sm', 'Approve TFWA1');
        btn.type = 'button';
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/waivers/${encodeURIComponent(w.id)}/approve`, {});
            showToast(`Waiver ${w.id} approved (TFWA1)`);
            await loadAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        actTd.appendChild(btn);
      } else {
        actTd.appendChild(el('span', 'mono', (w.certificate && w.certificate.kid) || '-'));
      }
      tr.append(
        el('td', 'mono', w.id),
        el('td', 'mono', w.importerId),
        el('td', null, w.reasonCode),
        el('td', null, w.requestedBy),
        (() => {
          const td = el('td');
          td.appendChild(statusBadge(w.status));
          return td;
        })(),
        el('td', 'mono', String(w.expiresAt || '').slice(0, 16)),
        actTd
      );
      tbody.appendChild(tr);
    }
  }

  function renderVault(vaultRes) {
    document.getElementById('vaultDecryptOutput').textContent = `Active Vault KEK: ${vaultRes.activeKekId} | Records: ${(vaultRes.artifacts || []).length}`;
    const tbody = document.getElementById('vaultTableBody');
    clearEl(tbody);
    for (const a of vaultRes.artifacts || []) {
      const tr = el('tr');
      const actTd = el('td');
      const row = el('div', 'btn-row');
      if (!a.shredded) {
        const decBtn = el('button', 'btn btn-secondary btn-sm', 'Decrypt');
        decBtn.type = 'button';
        decBtn.addEventListener('click', async () => {
          try {
            const dec = await api('POST', `/api/vault/artifacts/${encodeURIComponent(a.id)}/decrypt`, { reason: 'Studio inspection' });
            document.getElementById('vaultDecryptOutput').textContent = JSON.stringify(dec, null, 2);
          } catch (err) {
            showToast(err.message, true);
          }
        });
        const holdBtn = el('button', 'btn btn-warn btn-sm', a.legalHold ? 'Release Hold' : 'Set Hold');
        holdBtn.type = 'button';
        holdBtn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/vault/artifacts/${encodeURIComponent(a.id)}/legal-hold`, {
              legalHold: !a.legalHold,
              reason: 'Studio toggle',
            });
            showToast(`Legal hold updated on ${a.id}`);
            await loadAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        const shredBtn = el('button', 'btn btn-danger btn-sm', 'Shred');
        shredBtn.type = 'button';
        shredBtn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/vault/artifacts/${encodeURIComponent(a.id)}/shred`, { reason: 'Retention expired' });
            showToast(`Record ${a.id} crypto-shredded`);
            await loadAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        row.append(decBtn, holdBtn, shredBtn);
      } else {
        row.appendChild(el('span', 'badge badge-danger', 'SHREDDED'));
      }
      actTd.appendChild(row);
      tr.append(
        el('td', 'mono', a.id),
        el('td', 'mono', a.importerId),
        el('td', null, a.category),
        el('td', null, a.filename),
        el('td', null, a.legalHold ? '5-YR HOLD' : 'None'),
        actTd
      );
      tbody.appendChild(tr);
    }
  }

  function renderBrokerQueries(queries) {
    const tbody = document.getElementById('brokerQueriesBody');
    clearEl(tbody);
    for (const q of queries) {
      const tr = el('tr');
      const actTd = el('td');
      if (q.status === 'OPEN') {
        const btn = el('button', 'btn btn-ok btn-sm', 'Answer');
        btn.type = 'button';
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/broker/queries/${encodeURIComponent(q.id)}/answer`, {
              response: 'Confirmed: valid blanket certificate on file in CBP 19 CFR §163 vault.',
            });
            showToast(`Answered broker query ${q.id}`);
            await loadAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        actTd.appendChild(btn);
      } else {
        actTd.appendChild(el('span', 'mono', q.answeredBy || 'Answered'));
      }
      tr.append(
        el('td', 'mono', q.id),
        el('td', 'mono', q.entryNumber),
        el('td', null, q.subject),
        (() => {
          const td = el('td');
          td.appendChild(statusBadge(q.status));
          return td;
        })(),
        actTd
      );
      tbody.appendChild(tr);
    }
  }

  function renderWebhooks(webhooks) {
    const tbody = document.getElementById('webhooksTableBody');
    clearEl(tbody);
    for (const w of webhooks) {
      const tr = el('tr');
      const actTd = el('td');
      const rotBtn = el('button', 'btn btn-warn btn-sm', 'Rotate Secret');
      rotBtn.type = 'button';
      rotBtn.addEventListener('click', async () => {
        try {
          const r = await api('POST', `/api/webhooks/${encodeURIComponent(w.id)}/rotate-secret`, {});
          document.getElementById('securityOutput').textContent = JSON.stringify(r, null, 2);
          showToast(`Webhook ${w.id} secret rotated`);
        } catch (err) {
          showToast(err.message, true);
        }
      });
      actTd.appendChild(rotBtn);
      tr.append(
        el('td', 'mono', w.id),
        el('td', 'mono', w.url),
        el('td', null, (w.events || []).join(', ')),
        actTd
      );
      tbody.appendChild(tr);
    }
  }

  function renderAudit(auditRes) {
    const tbody = document.getElementById('auditTableBody');
    clearEl(tbody);
    for (const entry of auditRes.entries || []) {
      const tr = el('tr');
      tr.append(
        el('td', 'mono', String(entry.seq)),
        el('td', 'mono', String(entry.ts || '').slice(0, 19)),
        el('td', 'mono', entry.action),
        el('td', null, entry.actor),
        el('td', 'mono', entry.importerId || 'GLOBAL'),
        el('td', 'mono', String(entry.hash || '').slice(0, 16))
      );
      tbody.appendChild(tr);
    }
  }

  // --- Navigation & Event Wiring ---
  document.getElementById('navList').addEventListener('click', (ev) => {
    const btn = ev.target.closest('.nav-btn');
    if (!btn) return;
    const view = btn.getAttribute('data-view');
    document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));
    btn.classList.add('active');
    document.querySelectorAll('.view-panel').forEach((p) => p.classList.remove('active'));
    document.getElementById(`view-${view}`).classList.add('active');
    document.getElementById('viewTitle').textContent = VIEW_TITLES[view] || 'TariffForge';
  });

  document.getElementById('roleSelect').addEventListener('change', (ev) => {
    state.apiKey = ev.target.value;
    state.importerFilter = '';
    connectSse();
    loadAll();
  });

  document.getElementById('importerFilter').addEventListener('change', (ev) => {
    state.importerFilter = ev.target.value;
    loadAll();
  });

  document.getElementById('refreshAllBtn').addEventListener('click', loadAll);

  // Exports
  document.getElementById('dlClassificationsCsvBtn').addEventListener('click', () =>
    downloadWithAuth('/api/exports/classifications.csv', 'tariffforge-classifications.csv').catch((e) => showToast(e.message, true))
  );
  document.getElementById('dlOriginCertsCsvBtn').addEventListener('click', () =>
    downloadWithAuth('/api/exports/origin-certs.csv', 'tariffforge-origin-certs.csv').catch((e) => showToast(e.message, true))
  );
  document.getElementById('dlLandedCostCsvBtn').addEventListener('click', () =>
    downloadWithAuth('/api/exports/landed-cost.csv', 'tariffforge-landed-cost.csv').catch((e) => showToast(e.message, true))
  );
  document.getElementById('openDossierHtmlBtn').addEventListener('click', () => {
    const url = `/api/exports/customs-dossier.html?apiKey=${encodeURIComponent(state.apiKey)}${
      state.importerFilter ? `&importerId=${encodeURIComponent(state.importerFilter)}` : ''
    }`;
    window.open(url, '_blank', 'noopener');
  });

  // Quick Gate
  document.getElementById('quickGateForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const res = await api('POST', '/api/gate/evaluate', {
        importerId: document.getElementById('quickGateImporter').value.trim() || undefined,
        shipmentId: document.getElementById('quickGateShipment').value.trim() || undefined,
      });
      document.getElementById('quickGateResult').textContent = JSON.stringify(res, null, 2);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  // Classifier
  document.getElementById('classifyForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const res = await api('POST', '/api/classify', {
        productName: document.getElementById('clsProductName').value.trim(),
        materials: document.getElementById('clsMaterials').value.trim(),
        description: document.getElementById('clsDescription').value.trim(),
      });
      document.getElementById('classifyResult').textContent = JSON.stringify(res, null, 2);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  function readSkuPayload() {
    return {
      importerId: document.getElementById('skuImporterId').value.trim(),
      skuCode: document.getElementById('skuCode').value.trim(),
      productName: document.getElementById('skuName').value.trim(),
      hsCode: document.getElementById('skuHsCode').value.trim(),
      originCountry: document.getElementById('skuOrigin').value.trim(),
      unitValueCents: Number(document.getElementById('skuUnitCents').value || 10000),
      griJustification: document.getElementById('skuGri').value.trim(),
      materialComposition: [{ material: 'Primary Assembly', shareBps: 10000 }],
    };
  }

  document.getElementById('lintSkuBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/skus/lint', readSkuPayload());
      document.getElementById('skuLintResult').textContent = JSON.stringify(res, null, 2);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('createSkuForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const created = await api('POST', '/api/skus', readSkuPayload());
      document.getElementById('skuLintResult').textContent = JSON.stringify(created, null, 2);
      showToast(`SKU ${created.skuCode} created`);
      await loadAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  // Origin
  function readOriginPayload() {
    return {
      skuId: document.getElementById('origSkuId').value.trim(),
      ftaCode: document.getElementById('origFta').value,
      exportCountry: document.getElementById('origExport').value.trim(),
      importCountry: document.getElementById('origImport').value.trim(),
      rvcMethod: document.getElementById('origMethod').value,
      transactionValueCents: Number(document.getElementById('origTxCents').value || 0),
      productHsCode: '8504.40.95',
      bom: JSON.parse(document.getElementById('origBomJson').value),
    };
  }

  document.getElementById('evalOriginBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/origin/evaluate', readOriginPayload());
      document.getElementById('originEvalResult').textContent = JSON.stringify(res, null, 2);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('createOriginBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/origin/certificates', readOriginPayload());
      document.getElementById('originEvalResult').textContent = JSON.stringify(res, null, 2);
      showToast(`Origin assessment ${res.id} created`);
      await loadAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  // Landed Cost
  function readSimPayload() {
    return {
      importerId: document.getElementById('simImporterId').value.trim(),
      skuId: document.getElementById('simSkuId').value.trim() || undefined,
      originCountry: document.getElementById('simOrigin').value.trim(),
      destCountry: document.getElementById('simDest').value.trim(),
      transportMode: document.getElementById('simMode').value,
      quantity: Number(document.getElementById('simQty').value || 1),
      unitValueCents: Number(document.getElementById('simUnitCents').value || 10000),
      freightCents: Number(document.getElementById('simFreightCents').value || 0),
    };
  }

  document.getElementById('runSimBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/landed-cost/simulate', readSimPayload());
      document.getElementById('simResult').textContent = JSON.stringify(res, null, 2);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('compareCorridorsBtn').addEventListener('click', async () => {
    try {
      const base = readSimPayload();
      const res = await api('POST', '/api/landed-cost/compare', {
        base,
        corridors: [
          { label: 'China (Sec 301)', originCountry: 'CN', destCountry: 'US', transportMode: 'OCEAN' },
          { label: 'Vietnam (MFN)', originCountry: 'VN', destCountry: 'US', transportMode: 'OCEAN' },
          { label: 'Mexico (USMCA)', originCountry: 'MX', destCountry: 'US', transportMode: 'TRUCK', applyFtaPreference: true },
        ],
      });
      document.getElementById('simResult').textContent = JSON.stringify(res, null, 2);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('createShipmentBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/shipments', readSimPayload());
      document.getElementById('simResult').textContent = JSON.stringify(res, null, 2);
      showToast(`Shipment entry ${res.entryNumber} created`);
      await loadAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  // Governance
  document.getElementById('enableFreezeBtn').addEventListener('click', async () => {
    try {
      await api('POST', '/api/governance/audit-freeze', { active: true, reason: 'CBP Focused Assessment Audit Hold' });
      showToast('Global Customs Audit Freeze enabled');
      await loadAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('disableFreezeBtn').addEventListener('click', async () => {
    try {
      await api('POST', '/api/governance/audit-freeze', { active: false });
      showToast('Global Customs Audit Freeze lifted');
      await loadAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('runRadarBtn').addEventListener('click', async () => {
    try {
      const snap = await api('POST', '/api/radar/run', { force: false });
      document.getElementById('radarOutput').textContent = JSON.stringify(snap, null, 2);
      showToast(`Posture Radar snapshot ${snap.id} signed (TFPS1)`);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('forceRadarBtn').addEventListener('click', async () => {
    try {
      const snap = await api('POST', '/api/radar/run', { force: true });
      document.getElementById('radarOutput').textContent = JSON.stringify(snap, null, 2);
      showToast(`Forced Posture Radar snapshot ${snap.id} signed (TFPS1)`);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('waiverForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const w = await api('POST', '/api/waivers', {
        importerId: document.getElementById('waiverImporter').value.trim(),
        targetId: document.getElementById('waiverTarget').value.trim() || null,
        ttlHours: Number(document.getElementById('waiverTtl').value || 72),
        justification: document.getElementById('waiverJust').value.trim(),
      });
      showToast(`Waiver ${w.id} requested`);
      await loadAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  // Vault & Broker
  document.getElementById('vaultForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const meta = await api('POST', '/api/vault/artifacts', {
        importerId: document.getElementById('vaultImporter').value.trim(),
        category: document.getElementById('vaultCategory').value,
        filename: document.getElementById('vaultFilename').value.trim(),
        content: document.getElementById('vaultContent').value,
        legalHold: true,
      });
      showToast(`Encrypted record ${meta.id} stored (5-yr CBP hold)`);
      await loadAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('rotateKekBtn').addEventListener('click', async () => {
    try {
      const r = await api('POST', '/api/vault/rotate-kek', {});
      document.getElementById('vaultDecryptOutput').textContent = JSON.stringify(r, null, 2);
      showToast(`Vault KEK rotated to ${r.activeKekId}`);
      await loadAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('brokerInviteForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const inv = await api('POST', '/api/broker/invites', {
        brokerFirm: document.getElementById('invFirm').value.trim(),
        brokerEmail: document.getElementById('invEmail').value.trim(),
        importerIds: document.getElementById('invImporters').value.split(',').map((s) => s.trim()).filter(Boolean),
        pin: document.getElementById('invPin').value.trim(),
      });
      showToast(`Broker invite ${inv.id} created`);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  // Security & Webhooks
  document.getElementById('webhookForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const wh = await api('POST', '/api/webhooks', {
        url: document.getElementById('whUrl').value.trim(),
        events: document.getElementById('whEvents').value.split(',').map((s) => s.trim()).filter(Boolean),
      });
      document.getElementById('securityOutput').textContent = JSON.stringify(wh, null, 2);
      showToast(`Webhook ${wh.id} registered`);
      await loadAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('rotateKeysBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/security/keys/rotate', {});
      document.getElementById('securityOutput').textContent = JSON.stringify(res, null, 2);
      showToast(`Rotated signing key to ${res.activeKid}`);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('verifyAuditBtn').addEventListener('click', async () => {
    try {
      const res = await api('GET', '/api/audit/verify');
      document.getElementById('securityOutput').textContent = JSON.stringify(res, null, 2);
      showToast(res.valid ? `Audit chain intact (${res.count} entries)` : 'Audit chain integrity error!', !res.valid);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('verifyCertForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const res = await api('POST', '/api/certificates/verify', {
        token: document.getElementById('certTokenInput').value.trim(),
      });
      document.getElementById('securityOutput').textContent = JSON.stringify(res, null, 2);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  connectSse();
  loadAll();
})();
