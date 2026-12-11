'use strict';

(function () {
  const statusEl = document.getElementById('globalStatus');
  const apiKeySelect = document.getElementById('apiKeySelect');

  function getApiKey() {
    return apiKeySelect.value;
  }

  function setStatus(msg) {
    statusEl.textContent = msg;
  }

  function updateExportLinks() {
    const key = encodeURIComponent(getApiKey());
    document.getElementById('downloadBomCsvLink').href = `/api/exports/bom-compliance.csv?apiKey=${key}`;
    document.getElementById('downloadDocPackLink').href = `/api/exports/doc-pack.html?apiKey=${key}`;
    document.getElementById('downloadSubCsvLink').href = `/api/exports/substances.csv?apiKey=${key}`;
    document.getElementById('downloadDeclCsvLink').href = `/api/exports/declarations.csv?apiKey=${key}`;
  }

  async function api(method, path, body = null) {
    const headers = { 'X-Api-Key': getApiKey() };
    const opts = { method, headers };
    if (body !== null) {
      headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(path, opts);
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  function appendCell(tr, text) {
    const td = document.createElement('td');
    td.textContent = String(text ?? '');
    tr.appendChild(td);
    return td;
  }

  function renderKpis(kpis) {
    const grid = document.getElementById('kpiGrid');
    grid.replaceChildren();
    const cards = [
      ['Readiness', `${kpis.readinessPct}%`],
      ['SKUs Passing Gate', `${kpis.productsPassingGate}/${kpis.productsTotal}`],
      ['Tracked Substances', kpis.trackedSubstances],
      ['O5A SVHC Articles', kpis.svhcArticlesTotal],
      ['SCIP Certified', kpis.scipCertifiedCount],
      ['Open CAPs', kpis.openCaps],
      ['Vault Docs', kpis.vaultDocuments],
      ['Audit Chain', kpis.auditChainValid ? 'VALID' : 'BROKEN'],
    ];
    for (const [label, value] of cards) {
      const card = document.createElement('div');
      card.className = 'kpi-card';
      const l = document.createElement('div');
      l.className = 'label';
      l.textContent = label;
      const v = document.createElement('div');
      v.className = 'value';
      v.textContent = String(value);
      card.append(l, v);
      grid.appendChild(card);
    }
  }

  async function loadOverview() {
    const data = await api('GET', '/api/overview?year=2026');
    renderKpis(data.kpis);
    const tbody = document.getElementById('overviewProductsBody');
    tbody.replaceChildren();
    for (const ev of data.productEvaluations || []) {
      const tr = document.createElement('tr');
      appendCell(tr, ev.productSku);
      appendCell(tr, ev.productName);
      appendCell(tr, ev.regionCode);
      appendCell(tr, ev.gateStatus);
      appendCell(tr, ev.rohsStatus);
      appendCell(tr, ev.reachSvhcStatus);
      appendCell(tr, ev.tscaPfasStatus);
      appendCell(tr, `${(ev.fmdCoverageBps / 100).toFixed(1)}%`);
      tbody.appendChild(tr);
    }
    setStatus(`Active Role: ${data.actor.role} (${data.actor.regionScope}) — Chemical Readiness ${data.kpis.readinessPct}%`);
  }

  async function loadSubstancesAndExemptions() {
    const [subs, exms] = await Promise.all([api('GET', '/api/substances'), api('GET', '/api/exemptions')]);
    const sb = document.getElementById('substancesBody');
    sb.replaceChildren();
    for (const s of subs.substances || []) {
      const tr = document.createElement('tr');
      appendCell(tr, s.casNumber);
      appendCell(tr, s.name);
      appendCell(tr, s.rohsRestricted ? `${s.rohsLimitPpm} ppm` : '-');
      appendCell(tr, s.reachSvhc ? 'YES' : 'NO');
      appendCell(tr, s.reachAnnexXVII ? `${s.annexXVIILimitPpm} ppm` : 'NO');
      appendCell(tr, s.tscaPbt ? 'BANNED' : 'NO');
      appendCell(tr, s.pfasFamily ? (s.pfasPopBanned ? 'POP BAN' : 'TSCA 8(a)(7)') : 'NO');
      appendCell(tr, s.status);
      sb.appendChild(tr);
    }

    const eb = document.getElementById('exemptionsBody');
    eb.replaceChildren();
    for (const e of exms.exemptions || []) {
      const tr = document.createElement('tr');
      appendCell(tr, e.code);
      appendCell(tr, e.annex);
      appendCell(tr, e.description);
      appendCell(tr, (e.applicableCas || []).join(', '));
      appendCell(tr, e.expiresAt);
      appendCell(tr, e.evaluation ? e.evaluation.status : '');
      eb.appendChild(tr);
    }
  }

  async function loadDeclarations() {
    const data = await api('GET', '/api/declarations');
    const tb = document.getElementById('declarationsBody');
    tb.replaceChildren();
    for (const d of data.declarations || []) {
      const tr = document.createElement('tr');
      appendCell(tr, d.id);
      appendCell(tr, d.supplierCode);
      appendCell(tr, d.partNumber);
      appendCell(tr, d.ipcClass);
      appendCell(tr, d.massBalanceDriftBps);
      appendCell(tr, d.status);
      const td = document.createElement('td');
      if (d.status === 'SUBMITTED') {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn-secondary';
        btn.textContent = 'Certify (RFFM1)';
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/declarations/${encodeURIComponent(d.id)}/certify`, {});
            setStatus(`Certified FMD ${d.id}`);
            await refreshAll();
          } catch (err) {
            setStatus(`Certify failed: ${err.message}`);
          }
        });
        td.appendChild(btn);
      } else {
        td.textContent = d.certificate ? d.certificate.prefix : '-';
      }
      tr.appendChild(td);
      tb.appendChild(tr);
    }
  }

  async function loadScipAndCaps() {
    const [scip, caps] = await Promise.all([api('GET', '/api/scip'), api('GET', '/api/caps')]);
    const sb = document.getElementById('scipBody');
    sb.replaceChildren();
    for (const d of scip.dossiers || []) {
      const tr = document.createElement('tr');
      appendCell(tr, d.id);
      appendCell(tr, d.scipSubmissionNumber);
      appendCell(tr, d.productSku);
      appendCell(tr, d.svhcArticleCount);
      appendCell(tr, d.status);
      const td = document.createElement('td');
      if (d.status === 'DRAFT') {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn-secondary';
        btn.textContent = 'Certify (RFSC1)';
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/scip/${encodeURIComponent(d.id)}/certify`, {});
            setStatus(`Certified SCIP dossier ${d.id}`);
            await refreshAll();
          } catch (err) {
            setStatus(`SCIP certify failed: ${err.message}`);
          }
        });
        td.appendChild(btn);
      } else {
        td.textContent = d.certificate ? d.certificate.prefix : '-';
      }
      tr.appendChild(td);
      sb.appendChild(tr);
    }

    const cb = document.getElementById('capsBody');
    cb.replaceChildren();
    for (const c of caps.caps || []) {
      const tr = document.createElement('tr');
      appendCell(tr, c.id);
      appendCell(tr, c.productSku || '');
      appendCell(tr, c.partNumber || '');
      appendCell(tr, c.issueCode);
      appendCell(tr, c.status);
      appendCell(tr, c.remediationPlan);
      cb.appendChild(tr);
    }
  }

  async function loadVaultAndPortal() {
    const vault = await api('GET', '/api/vault/documents');
    const vb = document.getElementById('vaultBody');
    vb.replaceChildren();
    for (const d of vault.documents || []) {
      const tr = document.createElement('tr');
      appendCell(tr, d.id);
      appendCell(tr, d.supplierId);
      appendCell(tr, d.docType);
      appendCell(tr, d.title);
      appendCell(tr, d.legalHold ? 'HOLD' : 'NONE');
      appendCell(tr, d.shredded ? 'SHREDDED' : 'ENCRYPTED');
      vb.appendChild(tr);
    }

    try {
      const inv = await api('GET', '/api/portal/invites');
      const ib = document.getElementById('invitesBody');
      ib.replaceChildren();
      for (const i of inv.invites || []) {
        const tr = document.createElement('tr');
        appendCell(tr, i.inviteCode);
        appendCell(tr, i.supplierName);
        appendCell(tr, i.regionCode);
        appendCell(tr, (i.requestedParts || []).join(', '));
        appendCell(tr, i.active ? 'YES' : 'NO');
        ib.appendChild(tr);
      }
    } catch {
      document.getElementById('invitesBody').replaceChildren();
    }
  }

  async function loadGovernanceAndAudit() {
    const [jwks, waivers, audit] = await Promise.all([
      fetch('/.well-known/jwks.json').then((r) => r.json()),
      api('GET', '/api/waivers'),
      api('GET', '/api/audit'),
    ]);
    document.getElementById('jwksOutput').textContent = JSON.stringify(jwks, null, 2);

    const wb = document.getElementById('waiversBody');
    wb.replaceChildren();
    for (const w of waivers.waivers || []) {
      const tr = document.createElement('tr');
      appendCell(tr, w.id);
      appendCell(tr, w.productSku);
      appendCell(tr, w.scopeBlockerCode);
      appendCell(tr, w.status);
      appendCell(tr, w.expiresAt);
      wb.appendChild(tr);
    }

    const ab = document.getElementById('auditBody');
    ab.replaceChildren();
    for (const a of (audit.entries || []).slice(-25).reverse()) {
      const tr = document.createElement('tr');
      appendCell(tr, a.seq);
      appendCell(tr, a.timestamp);
      appendCell(tr, a.action);
      appendCell(tr, a.actor);
      appendCell(tr, a.regionCode || '-');
      appendCell(tr, String(a.hash || '').slice(0, 14));
      ab.appendChild(tr);
    }
  }

  async function refreshAll() {
    updateExportLinks();
    try {
      await Promise.all([
        loadOverview(),
        loadSubstancesAndExemptions(),
        loadDeclarations(),
        loadScipAndCaps(),
        loadVaultAndPortal(),
        loadGovernanceAndAudit(),
      ]);
    } catch (err) {
      setStatus(`Error: ${err.message}`);
    }
  }

  // Tab navigation
  document.getElementById('navTabs').addEventListener('click', (ev) => {
    const btn = ev.target.closest('button[data-view]');
    if (!btn) return;
    for (const b of document.querySelectorAll('#navTabs button')) b.classList.remove('active');
    for (const v of document.querySelectorAll('section.view')) v.classList.remove('active');
    btn.classList.add('active');
    document.getElementById(btn.getAttribute('data-view')).classList.add('active');
  });

  apiKeySelect.addEventListener('change', refreshAll);
  document.getElementById('refreshAllBtn').addEventListener('click', refreshAll);

  document.getElementById('runRadarBtn').addEventListener('click', async () => {
    try {
      const data = await api('POST', '/api/radar/sweep', { reportingYear: 2026 });
      setStatus(`Posture Radar RFPS1 issued: ${data.sweep.readinessPct}% ready, ${data.sweep.alertCount} alert(s).`);
      await refreshAll();
    } catch (err) {
      setStatus(`Radar error: ${err.message}`);
    }
  });

  document.getElementById('registerProductForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await api('POST', '/api/products', {
        sku: document.getElementById('prodSku').value.trim(),
        name: document.getElementById('prodName').value.trim(),
        regionCode: document.getElementById('prodRegion').value,
        taricCode: document.getElementById('prodTaric').value.trim(),
        bomLines: [
          {
            partNumber: document.getElementById('prodPartNumber').value.trim(),
            supplierId: document.getElementById('prodSupplierId').value.trim(),
            articleMassUg: Number(document.getElementById('prodMassUg').value),
            quantity: 1,
          },
        ],
      });
      setStatus('Product registered successfully.');
      await refreshAll();
    } catch (err) {
      setStatus(`Product registration failed: ${err.message}`);
    }
  });

  document.getElementById('checkGateBtn').addEventListener('click', async () => {
    try {
      const sku = document.getElementById('gateSkuInput').value.trim();
      const data = await api('GET', `/api/gate/release?productSku=${encodeURIComponent(sku)}&year=2026`);
      document.getElementById('gateOutput').textContent = JSON.stringify(data, null, 2);
    } catch (err) {
      document.getElementById('gateOutput').textContent = `Error: ${err.message}`;
    }
  });

  document.getElementById('validateCasBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/tools/validate-cas', { casNumber: document.getElementById('calcCasInput').value.trim() });
      document.getElementById('calcOutput').textContent = JSON.stringify(res, null, 2);
    } catch (err) {
      document.getElementById('calcOutput').textContent = `Error: ${err.message}`;
    }
  });

  document.getElementById('calcPpmBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/tools/calculate-ppm', {
        substanceMassUg: Number(document.getElementById('calcSubUg').value),
        homogeneousMaterialMassUg: Number(document.getElementById('calcMatUg').value),
      });
      document.getElementById('calcOutput').textContent = JSON.stringify(res, null, 2);
    } catch (err) {
      document.getElementById('calcOutput').textContent = `Error: ${err.message}`;
    }
  });

  function buildFmdPayload() {
    const partMass = Number(document.getElementById('fmdPartMassUg').value);
    const subMass = Number(document.getElementById('fmdSubMassUg').value);
    return {
      supplierId: document.getElementById('fmdSupplierId').value.trim(),
      partNumber: document.getElementById('fmdPartNumber').value.trim(),
      reportingYear: 2026,
      ipcClass: 'CLASS_D',
      partTotalMassUg: partMass,
      signatoryName: document.getElementById('fmdSignatory').value.trim(),
      materials: [
        {
          materialName: document.getElementById('fmdMaterialName').value.trim(),
          homogeneousMaterialMassUg: partMass,
          substances: [{ casNumber: document.getElementById('fmdCas').value.trim(), substanceMassUg: subMass }],
        },
      ],
    };
  }

  document.getElementById('lintFmdBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/declarations/lint', buildFmdPayload());
      document.getElementById('fmdLintOutput').textContent = JSON.stringify(res, null, 2);
    } catch (err) {
      document.getElementById('fmdLintOutput').textContent = `Error: ${err.message}`;
    }
  });

  document.getElementById('fmdForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const res = await api('POST', '/api/declarations', buildFmdPayload());
      document.getElementById('fmdLintOutput').textContent = JSON.stringify(res.declaration, null, 2);
      setStatus(`FMD ${res.declaration.id} submitted.`);
      await refreshAll();
    } catch (err) {
      document.getElementById('fmdLintOutput').textContent = `Error: ${err.message}`;
    }
  });

  document.getElementById('compileScipBtn').addEventListener('click', async () => {
    try {
      const sku = document.getElementById('scipSkuInput').value.trim();
      const res = await api('POST', '/api/scip', { productSku: sku, reportingYear: 2026 });
      setStatus(`Compiled ECHA SCIP dossier ${res.dossier.scipSubmissionNumber}`);
      await refreshAll();
    } catch (err) {
      setStatus(`SCIP compile failed: ${err.message}`);
    }
  });

  document.getElementById('rotateKekBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/vault/rotate-kek', {});
      setStatus(`Master KEK rotated to ${res.activeKekId} (${res.rewrappedSupplierDeks} DEKs rewrapped).`);
      await refreshAll();
    } catch (err) {
      setStatus(`KEK rotate failed: ${err.message}`);
    }
  });

  document.getElementById('rotateJwksBtn').addEventListener('click', async () => {
    try {
      await api('POST', '/api/security/keys/rotate', {});
      setStatus('Ed25519 JWKS rotated (2 active/previous verification keys retained).');
      await refreshAll();
    } catch (err) {
      setStatus(`JWKS rotate failed: ${err.message}`);
    }
  });

  document.getElementById('freezeRegionBtn').addEventListener('click', async () => {
    try {
      const regionCode = document.getElementById('freezeRegionInput').value.trim();
      await api('POST', '/api/governance/freeze', { regionCode, frozen: true, reason: 'Manual audit governance freeze' });
      setStatus(`Region ${regionCode} frozen.`);
      await refreshAll();
    } catch (err) {
      setStatus(`Freeze failed: ${err.message}`);
    }
  });

  document.getElementById('unfreezeRegionBtn').addEventListener('click', async () => {
    try {
      const regionCode = document.getElementById('freezeRegionInput').value.trim();
      await api('POST', '/api/governance/freeze', { regionCode, frozen: false });
      setStatus(`Region ${regionCode} unfrozen.`);
      await refreshAll();
    } catch (err) {
      setStatus(`Unfreeze failed: ${err.message}`);
    }
  });

  refreshAll();
})();
