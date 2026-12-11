'use strict';

(function initRecallForgeStudio() {
  const apiKeySelect = document.getElementById('apiKeySelect');
  const refreshBtn = document.getElementById('refreshBtn');
  const statusBanner = document.getElementById('statusBanner');

  let lastOverview = null;

  function getApiKey() {
    return apiKeySelect ? apiKeySelect.value : 'rf_admin_key';
  }

  function showStatus(msg, isError = false) {
    statusBanner.textContent = msg;
    statusBanner.classList.remove('hidden', 'error', 'ok');
    statusBanner.classList.add(isError ? 'error' : 'ok');
  }

  function clearEl(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function tdText(text, className = '') {
    const td = document.createElement('td');
    if (className) td.className = className;
    td.textContent = String(text ?? '');
    return td;
  }

  function makeBadge(text, variant = '') {
    const span = document.createElement('span');
    span.className = variant ? `badge ${variant}` : 'badge';
    span.textContent = String(text ?? '');
    return span;
  }

  function formatBps(bps) {
    return `${(Number(bps || 0) / 100).toFixed(2)}%`;
  }

  function formatCents(centsStr) {
    const n = Number(centsStr || 0);
    return `$${(n / 100).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
  }

  async function api(url, options = {}) {
    const headers = Object.assign({ 'x-api-key': getApiKey() }, options.headers || {});
    if (options.body && typeof options.body === 'object') {
      headers['Content-Type'] = 'application/json';
    }
    const res = await fetch(url, {
      method: options.method || 'GET',
      headers,
      body: options.body && typeof options.body === 'object' ? JSON.stringify(options.body) : options.body,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(`${data.code || res.status}: ${data.error || 'Request failed'}`);
    }
    return data;
  }

  function updateExportLinks() {
    const key = encodeURIComponent(getApiKey());
    const map = [
      ['exportRecallsCsv', `/api/exports/recalls.csv?apiKey=${key}`],
      ['exportShipmentsCsv', `/api/exports/shipments.csv?apiKey=${key}`],
      ['exportFilingsCsv', `/api/exports/filings.csv?apiKey=${key}`],
      ['exportAuditPackLink', `/api/exports/audit-pack.html?apiKey=${key}`],
    ];
    for (const [id, href] of map) {
      const el = document.getElementById(id);
      if (el) el.setAttribute('href', href);
    }
  }

  function renderOverview(ov) {
    lastOverview = ov;
    const grid = document.getElementById('kpiGrid');
    clearEl(grid);
    const cards = [
      ['Active Recalls', String(ov.activeRecalls)],
      ['Active Class I (24h)', String(ov.activeClass1Count)],
      ['Consignees Verified', `${ov.respondedShipments} / ${ov.totalShipments}`],
      ['Certified Agency Filings', String(ov.certifiedFilings)],
      ['Active Liability Exposure', formatCents(ov.activeProductLiabilityCents)],
      ['Global Stop-Ship Hold', ov.globalFreeze ? 'ACTIVE' : 'CLEAR'],
    ];
    for (const [label, val] of cards) {
      const card = document.createElement('div');
      card.className = 'kpi-card';
      const lEl = document.createElement('div');
      lEl.className = 'kpi-label';
      lEl.textContent = label;
      const vEl = document.createElement('div');
      vEl.className = 'kpi-value';
      vEl.textContent = val;
      card.appendChild(lEl);
      card.appendChild(vEl);
      grid.appendChild(card);
    }

    const body = document.getElementById('regionMatrixBody');
    clearEl(body);
    for (const r of ov.regionMatrix || []) {
      const tr = document.createElement('tr');
      tr.appendChild(tdText(r.region));
      tr.appendChild(tdText(r.total, 'num'));
      tr.appendChild(tdText(r.active, 'num'));
      tr.appendChild(tdText(r.class1, 'num'));
      tr.appendChild(tdText(r.closed, 'num'));
      body.appendChild(tr);
    }
  }

  function renderRecalls(recalls) {
    const tbody = document.getElementById('recallsTableBody');
    clearEl(tbody);
    for (const r of recalls) {
      const tr = document.createElement('tr');
      tr.appendChild(tdText(r.recallCode));
      tr.appendChild(tdText(`${r.sku} — ${r.productName}`));
      tr.appendChild(tdText(`${r.region} / ${r.authority}`));

      const classTd = document.createElement('td');
      const clsVariant = r.recallClass === 'CLASS_I' ? 'badge-danger' : r.recallClass === 'CLASS_II' ? 'badge-warn' : 'badge-ok';
      classTd.appendChild(makeBadge(`${r.recallClass} (${r.effectivenessLevel})`, clsVariant));
      tr.appendChild(classTd);

      const stTd = document.createElement('td');
      stTd.appendChild(makeBadge(r.status, r.status === 'TERMINATED_CLOSED' ? 'badge-ok' : 'badge-warn'));
      tr.appendChild(stTd);

      tr.appendChild(tdText(formatBps(r.massBalance?.massBalanceBps), 'num'));
      tr.appendChild(tdText(formatBps(r.massBalance?.effectivenessResponseBps), 'num'));

      const actTd = document.createElement('td');
      if (r.status === 'DRAFT_HHE_PENDING_APPROVAL') {
        const btn = document.createElement('button');
        btn.className = 'btn btn-sm';
        btn.type = 'button';
        btn.textContent = 'Launch (RFLC1)';
        btn.addEventListener('click', async () => {
          try {
            await api(`/api/recalls/${encodeURIComponent(r.id)}/launch`, { method: 'POST', body: {} });
            showStatus(`Launched ${r.recallCode} with Ed25519 RFLC1 certificate.`);
            await refreshAll();
          } catch (err) {
            showStatus(err.message, true);
          }
        });
        actTd.appendChild(btn);
      } else if (r.status === 'ACTIVE_RECALL') {
        const dispBtn = document.createElement('button');
        dispBtn.className = 'btn btn-secondary btn-sm';
        dispBtn.type = 'button';
        dispBtn.textContent = 'Dispatch FSN';
        dispBtn.addEventListener('click', async () => {
          try {
            const out = await api(`/api/recalls/${encodeURIComponent(r.id)}/dispatch-notices`, {
              method: 'POST',
              body: { channel: 'CERTIFIED_MAIL_AND_PHONE' },
            });
            showStatus(`Dispatched FSN notices to ${out.dispatchedCount} consignee(s).`);
            await refreshAll();
          } catch (err) {
            showStatus(err.message, true);
          }
        });
        actTd.appendChild(dispBtn);

        const closeBtn = document.createElement('button');
        closeBtn.className = 'btn btn-sm';
        closeBtn.type = 'button';
        closeBtn.textContent = 'Close (RFCL1)';
        closeBtn.addEventListener('click', async () => {
          try {
            await api(`/api/recalls/${encodeURIComponent(r.id)}/close`, { method: 'POST', body: {} });
            showStatus(`Terminated ${r.recallCode} with Ed25519 RFCL1 certificate.`);
            await refreshAll();
          } catch (err) {
            showStatus(err.message, true);
          }
        });
        actTd.appendChild(closeBtn);
      }
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    }
  }

  function renderLots(lots) {
    const tbody = document.getElementById('lotsTableBody');
    clearEl(tbody);
    for (const l of lots) {
      const tr = document.createElement('tr');
      tr.appendChild(tdText(l.lotNumber));
      tr.appendChild(tdText(l.recallId));
      tr.appendChild(tdText(l.sku));
      tr.appendChild(tdText(l.manufacturingPlant));
      tr.appendChild(tdText(l.manufacturedUnits, 'num'));
      tr.appendChild(tdText(l.quarantinedInPlantUnits, 'num'));
      tr.appendChild(tdText(l.shippedUnits, 'num'));
      tbody.appendChild(tr);
    }
  }

  function renderShipments(shipments) {
    const tbody = document.getElementById('shipmentsTableBody');
    clearEl(tbody);
    for (const s of shipments) {
      const tr = document.createElement('tr');
      tr.appendChild(tdText(s.id));
      tr.appendChild(tdText(`${s.recallId} / ${s.lotNumber}`));
      tr.appendChild(tdText(s.distributorName));
      tr.appendChild(tdText(s.shippedUnits, 'num'));
      tr.appendChild(tdText(s.noticeStatus));
      const respTd = document.createElement('td');
      respTd.appendChild(
        makeBadge(
          s.responseStatus,
          s.responseStatus === 'RESPONDED_VERIFIED'
            ? 'badge-ok'
            : s.responseStatus === 'NON_RESPONSIVE_ESCALATED'
              ? 'badge-danger'
              : 'badge-warn'
        )
      );
      tr.appendChild(respTd);
      tr.appendChild(tdText((s.followUpAttempts || []).length, 'num'));

      const actTd = document.createElement('td');
      const fuBtn = document.createElement('button');
      fuBtn.className = 'btn btn-secondary btn-sm';
      fuBtn.type = 'button';
      fuBtn.textContent = '+ Follow-Up';
      fuBtn.addEventListener('click', async () => {
        try {
          await api(`/api/shipments/${encodeURIComponent(s.id)}/followup`, {
            method: 'POST',
            body: { channel: 'PHONE_ESCALATION', outcome: 'NO_ANSWER' },
          });
          showStatus(`Recorded statutory follow-up attempt on ${s.id}.`);
          await refreshAll();
        } catch (err) {
          showStatus(err.message, true);
        }
      });
      actTd.appendChild(fuBtn);
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    }
  }

  function renderFilings(filings) {
    const tbody = document.getElementById('filingsTableBody');
    clearEl(tbody);
    for (const f of filings) {
      const tr = document.createElement('tr');
      tr.appendChild(tdText(f.id));
      tr.appendChild(tdText(f.recallCode));
      tr.appendChild(tdText(f.authority));
      tr.appendChild(tdText(f.agencyCaseRef));
      tr.appendChild(tdText(f.dueAt));
      tr.appendChild(tdText(f.status));
      const actTd = document.createElement('td');
      if (f.status !== 'SUBMITTED_CERTIFIED') {
        const certBtn = document.createElement('button');
        certBtn.className = 'btn btn-sm';
        certBtn.type = 'button';
        certBtn.textContent = 'Certify (RFDA1)';
        certBtn.addEventListener('click', async () => {
          try {
            await api(`/api/filings/${encodeURIComponent(f.id)}/certify`, { method: 'POST', body: {} });
            showStatus(`Certified agency filing ${f.id} with Ed25519 RFDA1.`);
            await refreshAll();
          } catch (err) {
            showStatus(err.message, true);
          }
        });
        actTd.appendChild(certBtn);
      }
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    }
  }

  function renderVault(vaultData) {
    const tbody = document.getElementById('vaultTableBody');
    clearEl(tbody);
    for (const d of vaultData.documents || []) {
      const tr = document.createElement('tr');
      tr.appendChild(tdText(d.id));
      tr.appendChild(tdText(d.region));
      tr.appendChild(tdText(d.docType));
      tr.appendChild(tdText(d.title));
      tr.appendChild(tdText(d.legalHold ? 'HELD (7-YR)' : 'NONE'));
      tr.appendChild(tdText(d.shredded ? 'SHREDDED' : 'ENCRYPTED'));

      const actTd = document.createElement('td');
      if (!d.shredded) {
        const decBtn = document.createElement('button');
        decBtn.className = 'btn btn-secondary btn-sm';
        decBtn.type = 'button';
        decBtn.textContent = 'Decrypt';
        decBtn.addEventListener('click', async () => {
          try {
            const out = await api(`/api/vault/documents/${encodeURIComponent(d.id)}/decrypt`, { method: 'POST', body: {} });
            const box = document.getElementById('vaultDecryptBox');
            box.textContent = `[${out.meta.id}] ${out.meta.title}\n${out.content}`;
            box.classList.remove('hidden');
          } catch (err) {
            showStatus(err.message, true);
          }
        });
        actTd.appendChild(decBtn);
      }
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    }
  }

  function renderAudit(auditData) {
    const stEl = document.getElementById('auditChainStatus');
    stEl.textContent = auditData.verification.valid
      ? `SHA-256 Audit Chain VERIFIED (${auditData.verification.count} entries | Head: ${auditData.verification.headHash.slice(0, 16)}...)`
      : `AUDIT CHAIN BROKEN: ${auditData.verification.reason}`;
    const tbody = document.getElementById('auditTableBody');
    clearEl(tbody);
    for (const e of auditData.entries || []) {
      const tr = document.createElement('tr');
      tr.appendChild(tdText(e.seq));
      tr.appendChild(tdText(e.timestamp));
      tr.appendChild(tdText(e.action));
      tr.appendChild(tdText(e.actor));
      tr.appendChild(tdText(e.region || 'GLOBAL'));
      tr.appendChild(tdText(e.targetId || ''));
      tbody.appendChild(tr);
    }
  }

  async function refreshAll() {
    updateExportLinks();
    try {
      const [ov, recallsData, lotsData, shpData, filData, auditData] = await Promise.all([
        api('/api/overview'),
        api('/api/recalls'),
        api('/api/lots'),
        api('/api/shipments'),
        api('/api/filings'),
        api('/api/audit'),
      ]);
      renderOverview(ov);
      renderRecalls(recallsData.recalls || []);
      renderLots(lotsData.lots || []);
      renderShipments(shpData.shipments || []);
      renderFilings(filData.filings || []);
      renderAudit(auditData);
      try {
        const vaultData = await api('/api/vault/documents');
        renderVault(vaultData);
      } catch {
        // Roles without vault:read gracefully skip vault listing
      }
      const gate = await api('/api/gate/stop-ship');
      document.getElementById('gateResultBox').textContent = JSON.stringify(gate, null, 2);
    } catch (err) {
      showStatus(err.message, true);
    }
  }

  document.querySelectorAll('.tab-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.tab-btn').forEach((b) => b.classList.remove('active'));
      document.querySelectorAll('.view-panel').forEach((p) => p.classList.remove('active'));
      btn.classList.add('active');
      const panel = document.getElementById(`view-${btn.getAttribute('data-view')}`);
      if (panel) panel.classList.add('active');
    });
  });

  if (apiKeySelect) apiKeySelect.addEventListener('change', refreshAll);
  if (refreshBtn) refreshBtn.addEventListener('click', refreshAll);

  const gateForm = document.getElementById('gateCheckForm');
  if (gateForm) {
    gateForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(gateForm);
      const params = new URLSearchParams();
      if (fd.get('sku')) params.set('sku', String(fd.get('sku')));
      if (fd.get('lotNumber')) params.set('lotNumber', String(fd.get('lotNumber')));
      try {
        const gate = await api(`/api/gate/stop-ship?${params.toString()}`);
        document.getElementById('gateResultBox').textContent = JSON.stringify(gate, null, 2);
        showStatus(`Stop-Ship Gate: ${gate.gateStatus} (${gate.blockerCount} blockers)`);
      } catch (err) {
        showStatus(err.message, true);
      }
    });
  }

  const runRadarBtn = document.getElementById('runRadarBtn');
  if (runRadarBtn) {
    runRadarBtn.addEventListener('click', async () => {
      try {
        const res = await api('/api/radar/run', { method: 'POST', body: {} });
        showStatus(`Posture Radar RFPS1 issued: Score ${res.summary.postureScore}/100 (Grade ${res.summary.grade}).`);
        await refreshAll();
      } catch (err) {
        showStatus(err.message, true);
      }
    });
  }

  const createRecallForm = document.getElementById('createRecallForm');
  if (createRecallForm) {
    createRecallForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(createRecallForm);
      try {
        const out = await api('/api/recalls', {
          method: 'POST',
          body: {
            recallCode: fd.get('recallCode'),
            sku: fd.get('sku'),
            productName: fd.get('productName'),
            authority: fd.get('authority'),
            severity: fd.get('severity'),
            probability: fd.get('probability'),
            injuriesReported: Number(fd.get('injuriesReported') || 0),
            deathsReported: Number(fd.get('deathsReported') || 0),
            defectSummary: fd.get('defectSummary'),
          },
        });
        showStatus(`Created recall draft ${out.recall.recallCode} (${out.recall.recallClass}).`);
        createRecallForm.reset();
        await refreshAll();
      } catch (err) {
        showStatus(err.message, true);
      }
    });
  }

  const previewHheBtn = document.getElementById('previewHheBtn');
  if (previewHheBtn && createRecallForm) {
    previewHheBtn.addEventListener('click', async () => {
      const fd = new FormData(createRecallForm);
      try {
        const out = await api('/api/hhe/evaluate', {
          method: 'POST',
          body: {
            authority: fd.get('authority'),
            severity: fd.get('severity'),
            probability: fd.get('probability'),
            injuriesReported: Number(fd.get('injuriesReported') || 0),
            deathsReported: Number(fd.get('deathsReported') || 0),
          },
        });
        const box = document.getElementById('hhePreviewBox');
        box.textContent = JSON.stringify(out.hhe, null, 2);
        box.classList.remove('hidden');
      } catch (err) {
        showStatus(err.message, true);
      }
    });
  }

  const registerLotForm = document.getElementById('registerLotForm');
  if (registerLotForm) {
    registerLotForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(registerLotForm);
      try {
        const out = await api('/api/lots', {
          method: 'POST',
          body: {
            recallId: fd.get('recallId'),
            lotNumber: fd.get('lotNumber'),
            manufacturingPlant: fd.get('manufacturingPlant'),
            manufacturedUnits: Number(fd.get('manufacturedUnits')),
            quarantinedInPlantUnits: Number(fd.get('quarantinedInPlantUnits') || 0),
            shippedUnits: Number(fd.get('shippedUnits') || 0),
            unitCostCents: Number(fd.get('unitCostCents') || 0),
          },
        });
        showStatus(`Registered lot ${out.lot.lotNumber}.`);
        registerLotForm.reset();
        await refreshAll();
      } catch (err) {
        showStatus(err.message, true);
      }
    });
  }

  const registerShipmentForm = document.getElementById('registerShipmentForm');
  if (registerShipmentForm) {
    registerShipmentForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(registerShipmentForm);
      try {
        const out = await api('/api/shipments', {
          method: 'POST',
          body: {
            recallId: fd.get('recallId'),
            lotNumber: fd.get('lotNumber'),
            distributorId: fd.get('distributorId'),
            distributorName: fd.get('distributorName'),
            distributorEmail: fd.get('distributorEmail'),
            shippedUnits: Number(fd.get('shippedUnits')),
          },
        });
        showStatus(`Registered shipment ${out.shipment.id}.`);
        registerShipmentForm.reset();
        await refreshAll();
      } catch (err) {
        showStatus(err.message, true);
      }
    });
  }

  const createFilingForm = document.getElementById('createFilingForm');
  if (createFilingForm) {
    createFilingForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(createFilingForm);
      try {
        const out = await api('/api/filings', {
          method: 'POST',
          body: {
            recallId: fd.get('recallId'),
            authority: fd.get('authority'),
            filingType: fd.get('filingType'),
            agencyCaseRef: fd.get('agencyCaseRef'),
            summary: fd.get('summary'),
          },
        });
        showStatus(`Prepared agency filing ${out.filing.id}.`);
        createFilingForm.reset();
        await refreshAll();
      } catch (err) {
        showStatus(err.message, true);
      }
    });
  }

  const vaultUploadForm = document.getElementById('vaultUploadForm');
  if (vaultUploadForm) {
    vaultUploadForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(vaultUploadForm);
      try {
        const out = await api('/api/vault/documents', {
          method: 'POST',
          body: {
            recallId: fd.get('recallId') || null,
            region: fd.get('region') || 'US',
            docType: fd.get('docType'),
            title: fd.get('title'),
            content: fd.get('content'),
          },
        });
        showStatus(`Encrypted & stored vault document ${out.document.id}.`);
        vaultUploadForm.reset();
        await refreshAll();
      } catch (err) {
        showStatus(err.message, true);
      }
    });
  }

  const rotateKekBtn = document.getElementById('rotateKekBtn');
  if (rotateKekBtn) {
    rotateKekBtn.addEventListener('click', async () => {
      try {
        const out = await api('/api/vault/rotate-kek', { method: 'POST', body: {} });
        showStatus(`Vault KEK rotated to ${out.activeKekId}.`);
      } catch (err) {
        showStatus(err.message, true);
      }
    });
  }

  const toggleFreezeBtn = document.getElementById('toggleFreezeBtn');
  if (toggleFreezeBtn) {
    toggleFreezeBtn.addEventListener('click', async () => {
      try {
        const nextState = !(lastOverview && lastOverview.globalFreeze);
        await api('/api/governance/freeze', {
          method: 'POST',
          body: { enabled: nextState, reason: 'Executive QA Regulatory Stop-Ship Hold' },
        });
        showStatus(`Global Regulatory Hold set to ${nextState ? 'ACTIVE' : 'CLEAR'}.`);
        await refreshAll();
      } catch (err) {
        showStatus(err.message, true);
      }
    });
  }

  const rotateJwksBtn = document.getElementById('rotateJwksBtn');
  if (rotateJwksBtn) {
    rotateJwksBtn.addEventListener('click', async () => {
      try {
        const out = await api('/api/keys/rotate', { method: 'POST', body: {} });
        showStatus(`Rotated Ed25519 JWKS (${out.jwks.keys.length} retained public keys).`);
      } catch (err) {
        showStatus(err.message, true);
      }
    });
  }

  const createWebhookForm = document.getElementById('createWebhookForm');
  if (createWebhookForm) {
    createWebhookForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(createWebhookForm);
      try {
        const out = await api('/api/webhooks', {
          method: 'POST',
          body: { name: fd.get('name'), url: fd.get('url'), events: ['*'] },
        });
        showStatus(`Registered webhook ${out.webhook.id}.`);
        createWebhookForm.reset();
      } catch (err) {
        showStatus(err.message, true);
      }
    });
  }

  refreshAll();
})();
