'use strict';

(function () {
  const state = {
    role: 'ADMIN',
    overview: null,
    cnCatalog: [],
    importers: [],
    installations: [],
    disclosures: [],
    imports: [],
    certTransactions: [],
    declarations: [],
    waivers: [],
    vault: { documents: [] },
    audit: { entries: [], verification: { valid: true } },
  };

  function el(tag, attrs, text) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (k === 'className') node.className = v;
        else node.setAttribute(k, v);
      }
    }
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function showToast(msg) {
    const t = document.getElementById('toast');
    t.textContent = msg;
    t.classList.add('visible');
    clearTimeout(showToast._timer);
    showToast._timer = setTimeout(() => t.classList.remove('visible'), 3600);
  }

  function formatEur(cents) {
    const n = Number(cents || 0) / 100;
    return `EUR ${n.toFixed(2)}`;
  }

  function formatTco2e(gco2e) {
    const n = Number(gco2e || 0) / 1000000;
    return n.toFixed(3);
  }

  async function api(method, url, body) {
    const headers = {
      'X-Role': state.role,
      'X-Actor-Id': `ui_${state.role.toLowerCase()}`,
      'X-Actor-Email': `${state.role.toLowerCase()}@cbamforge.eu`,
    };
    const opts = { method, headers };
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(url, opts);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || `Request failed (${res.status})`);
    }
    return data;
  }

  function pill(text, kind) {
    return el('span', { className: `pill pill-${kind}` }, text);
  }

  function renderKpis() {
    const grid = document.getElementById('kpiGrid');
    clearNode(grid);
    const ov = state.overview;
    if (!ov) return;
    const items = [
      ['EU Importers', ov.importerCount],
      ['Net Chargeable tCO2e', `${formatTco2e(ov.totalNetChargeableEmissionsGco2e)} t`],
      ['Certificates Required', ov.totalCertificatesRequired],
      ['Held / Surrendered', `${ov.totalCertificatesHeld} / ${ov.totalCertificatesSurrendered}`],
      ['Estimated 2026 Liability', formatEur(ov.totalEstimatedLiabilityEurCents)],
      ['Global Customs Freeze', ov.globalFreezeActive ? 'ACTIVE' : 'CLEAR'],
    ];
    for (const [label, val] of items) {
      const card = el('div', { className: 'kpi-card' });
      card.appendChild(el('span', { className: 'kpi-label' }, label));
      card.appendChild(el('strong', { className: 'kpi-val' }, val));
      grid.appendChild(card);
    }
  }

  function populateSelects() {
    const impSelects = ['consImporter', 'certImporter', 'declImporter'];
    for (const id of impSelects) {
      const sel = document.getElementById(id);
      if (!sel) continue;
      clearNode(sel);
      for (const imp of state.importers) {
        sel.appendChild(el('option', { value: imp.id }, `${imp.eori} — ${imp.legalName}`));
      }
    }
    const cnSel = document.getElementById('consCn');
    if (cnSel) {
      clearNode(cnSel);
      for (const c of state.cnCatalog) {
        cnSel.appendChild(el('option', { value: c.cnCode }, `${c.cnCode} — ${c.sector} (${c.name.slice(0, 38)})`));
      }
    }
    const instSel = document.getElementById('consInst');
    if (instSel) {
      clearNode(instSel);
      instSel.appendChild(el('option', { value: '' }, '-- Default / Unspecified --'));
      for (const inst of state.installations) {
        instSel.appendChild(el('option', { value: inst.id }, `${inst.name} (${inst.countryCode})`));
      }
    }
  }

  function renderImporters() {
    const tbody = document.getElementById('importersBody');
    clearNode(tbody);
    for (const imp of state.importers) {
      const tr = el('tr');
      tr.appendChild(el('td', null, imp.eori));
      tr.appendChild(el('td', null, imp.legalName));
      tr.appendChild(el('td', null, imp.memberState));
      const tdStatus = el('td');
      tdStatus.appendChild(pill(imp.declarantStatus, imp.declarantStatus === 'AUTHORIZED' ? 'ok' : 'warn'));
      tr.appendChild(tdStatus);
      const dm = imp.deMinimis;
      tr.appendChild(el('td', null, `${dm.status} (${(Number(dm.cumulativeMassKg) / 1000).toFixed(1)}t / 50t)`));
      tr.appendChild(el('td', null, imp.certificateAccount.ytdCertificatesRequired));
      tr.appendChild(el('td', null, imp.certificateAccount.heldBalanceCertificates));
      tr.appendChild(el('td', null, imp.certificateAccount.surrenderedCertificates));
      const tdGate = el('td');
      tdGate.appendChild(pill(imp.customsGate.decision, imp.customsGate.decision === 'PASS' ? 'ok' : 'danger'));
      tr.appendChild(tdGate);
      tbody.appendChild(tr);
    }
  }

  function renderImports() {
    const tbody = document.getElementById('importsBody');
    clearNode(tbody);
    for (const imp of state.imports) {
      const tr = el('tr');
      tr.appendChild(el('td', null, imp.mrn));
      tr.appendChild(el('td', null, imp.eori));
      tr.appendChild(el('td', null, `${imp.cnCode} (${imp.sector})`));
      tr.appendChild(el('td', null, `${imp.reportingYear}-${imp.quarter}`));
      const tdM = el('td');
      tdM.appendChild(pill(imp.methodology, imp.methodology === 'ACTUAL_VERIFIED' ? 'ok' : 'warn'));
      tr.appendChild(tdM);
      tr.appendChild(el('td', null, imp.unit === 'MWH' ? `${Number(imp.quantityMwhMilli) / 1000} MWh` : `${Number(imp.netMassKg) / 1000} t`));
      tr.appendChild(el('td', null, `${formatTco2e(imp.freeAllocationDeductionGco2e)} t`));
      tr.appendChild(el('td', null, `${imp.netChargeableTco2e} t`));
      tr.appendChild(el('td', null, imp.certificatesRequired));
      tr.appendChild(el('td', null, `EUR ${imp.estimatedLiabilityEur}`));
      tbody.appendChild(tr);
    }
  }

  function renderInstallations() {
    const tbody = document.getElementById('installationsBody');
    clearNode(tbody);
    for (const inst of state.installations) {
      const tr = el('tr');
      tr.appendChild(el('td', null, inst.name));
      tr.appendChild(el('td', null, `${inst.countryCode} (${inst.unLocode})`));
      tr.appendChild(el('td', null, inst.sector));
      tr.appendChild(el('td', null, inst.productionRoute));
      tr.appendChild(el('td', null, inst.accreditedVerifierName));
      tr.appendChild(el('td', null, inst.originCarbonScheme || 'NONE'));
      tbody.appendChild(tr);
    }

    const dtbody = document.getElementById('disclosuresBody');
    clearNode(dtbody);
    for (const d of state.disclosures) {
      const tr = el('tr');
      tr.appendChild(el('td', null, d.id));
      tr.appendChild(el('td', null, d.installationName));
      tr.appendChild(el('td', null, d.cnCode));
      tr.appendChild(el('td', null, d.reportingYear));
      tr.appendChild(el('td', null, d.totalDirectSeeGco2ePerUnit));
      const tdS = el('td');
      tdS.appendChild(pill(d.verificationStatus, d.verificationStatus === 'ACTUAL_VERIFIED' ? 'ok' : 'warn'));
      tr.appendChild(tdS);
      const tdA = el('td');
      if (d.verificationStatus !== 'ACTUAL_VERIFIED') {
        const btn = el('button', { className: 'btn btn-sm', type: 'button' }, 'Verify (CBEM1)');
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/emissions/${encodeURIComponent(d.id)}/verify`, {});
            showToast(`Verified disclosure ${d.id} with CBEM1 seal`);
            await loadAll();
          } catch (err) {
            showToast(err.message);
          }
        });
        tdA.appendChild(btn);
      } else {
        tdA.appendChild(el('span', { className: 'kpi-label' }, d.certificate?.kid || 'SEALED'));
      }
      tr.appendChild(tdA);
      dtbody.appendChild(tr);
    }
  }

  function renderCertificates() {
    const tbody = document.getElementById('certsBody');
    clearNode(tbody);
    for (const t of state.certTransactions) {
      const tr = el('tr');
      tr.appendChild(el('td', null, t.id));
      tr.appendChild(el('td', null, t.type));
      tr.appendChild(el('td', null, t.eori));
      tr.appendChild(el('td', null, t.reportingYear));
      tr.appendChild(el('td', null, t.quantityCertificates));
      tr.appendChild(el('td', null, formatEur(t.totalEurCents)));
      const tdS = el('td');
      tdS.appendChild(pill(t.status, t.status === 'CERTIFIED' || t.status === 'SETTLED' ? 'ok' : 'warn'));
      tr.appendChild(tdS);
      const tdA = el('td');
      if (t.type === 'SURRENDER' && t.status === 'PENDING_CERTIFICATION') {
        const btn = el('button', { className: 'btn btn-sm', type: 'button' }, 'Certify (CBSR1)');
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/certificates/surrender/${encodeURIComponent(t.id)}/certify`, {});
            showToast(`Surrender ${t.id} certified with CBSR1`);
            await loadAll();
          } catch (err) {
            showToast(err.message);
          }
        });
        tdA.appendChild(btn);
      } else {
        tdA.appendChild(el('span', { className: 'kpi-label' }, t.certificate?.kid || '—'));
      }
      tr.appendChild(tdA);
      tbody.appendChild(tr);
    }
  }

  function renderDeclarations() {
    const tbody = document.getElementById('declarationsBody');
    clearNode(tbody);
    for (const d of state.declarations) {
      const tr = el('tr');
      tr.appendChild(el('td', null, d.id));
      tr.appendChild(el('td', null, d.eori));
      tr.appendChild(el('td', null, `${d.reportingYear} ${d.periodType}${d.quarter ? `-${d.quarter}` : ''}`));
      tr.appendChild(el('td', null, d.totalCertificatesRequired));
      const tdS = el('td');
      tdS.appendChild(pill(d.status, d.status === 'CERTIFIED' ? 'ok' : 'info'));
      tr.appendChild(tdS);
      const tdA = el('td');
      const row = el('div', { className: 'action-row' });
      if (d.status !== 'CERTIFIED') {
        const btn = el('button', { className: 'btn btn-sm', type: 'button' }, 'Certify (CBDC1)');
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/declarations/${encodeURIComponent(d.id)}/certify`, {});
            showToast(`Declaration ${d.id} sealed with CBDC1`);
            await loadAll();
          } catch (err) {
            showToast(err.message);
          }
        });
        row.appendChild(btn);
      }
      row.appendChild(
        el('a', { className: 'btn btn-secondary btn-sm', href: `/api/declarations/${encodeURIComponent(d.id)}/xml` }, 'XML')
      );
      tdA.appendChild(row);
      tr.appendChild(tdA);
      tbody.appendChild(tr);
    }
  }

  function renderGovernance() {
    const tbody = document.getElementById('waiversBody');
    clearNode(tbody);
    for (const w of state.waivers) {
      const tr = el('tr');
      tr.appendChild(el('td', null, w.id));
      tr.appendChild(el('td', null, w.eori));
      tr.appendChild(el('td', null, w.scopeType));
      const tdS = el('td');
      tdS.appendChild(pill(w.status, w.status === 'APPROVED' ? 'ok' : 'warn'));
      tr.appendChild(tdS);
      tr.appendChild(el('td', null, w.expiresAt));
      tbody.appendChild(tr);
    }
  }

  function renderVaultAndAudit() {
    const vbody = document.getElementById('vaultBody');
    clearNode(vbody);
    for (const d of state.vault.documents || []) {
      const tr = el('tr');
      tr.appendChild(el('td', null, d.id));
      tr.appendChild(el('td', null, d.docType));
      tr.appendChild(el('td', null, d.title));
      tr.appendChild(el('td', null, d.memberState));
      tr.appendChild(el('td', null, d.legalHold ? 'LOCKED (7-YR)' : 'NONE'));
      tr.appendChild(el('td', null, d.shredded ? 'SHREDDED' : 'ENCRYPTED'));
      vbody.appendChild(tr);
    }

    const badge = document.getElementById('auditChainBadge');
    badge.textContent = state.audit.verification?.valid ? `CHAIN VALID (${state.audit.verification.count})` : 'BROKEN';
    badge.className = `pill ${state.audit.verification?.valid ? 'pill-ok' : 'pill-danger'}`;

    const abody = document.getElementById('auditBody');
    clearNode(abody);
    for (const e of (state.audit.entries || []).slice(-30).reverse()) {
      const tr = el('tr');
      tr.appendChild(el('td', null, e.seq));
      tr.appendChild(el('td', null, e.action));
      tr.appendChild(el('td', null, e.actor));
      tr.appendChild(el('td', null, e.memberState || 'ALL'));
      tr.appendChild(el('td', null, e.targetId || '—'));
      tr.appendChild(el('td', null, e.timestamp));
      abody.appendChild(tr);
    }
  }

  async function loadAll() {
    try {
      const [ovRes, impRes, instRes, impsRes, certRes, declRes, waivRes, vaultRes, audRes] = await Promise.all([
        api('GET', '/api/overview?year=2026'),
        api('GET', '/api/importers?year=2026'),
        api('GET', '/api/installations'),
        api('GET', '/api/imports?year=2026'),
        api('GET', '/api/certificates?year=2026'),
        api('GET', '/api/declarations'),
        api('GET', '/api/waivers'),
        api('GET', '/api/vault'),
        api('GET', '/api/audit'),
      ]);
      state.overview = ovRes.overview;
      state.cnCatalog = ovRes.cnCatalog || [];
      state.importers = impRes.importers || [];
      state.installations = instRes.installations || [];
      state.disclosures = instRes.disclosures || [];
      state.imports = impsRes.imports || [];
      state.certTransactions = certRes.transactions || [];
      state.declarations = declRes.declarations || [];
      state.waivers = waivRes.waivers || [];
      state.vault = vaultRes;
      state.audit = audRes;

      renderKpis();
      populateSelects();
      renderImporters();
      renderImports();
      renderInstallations();
      renderCertificates();
      renderDeclarations();
      renderGovernance();
      renderVaultAndAudit();
    } catch (err) {
      showToast(err.message);
    }
  }

  function bindEvents() {
    for (const tab of document.querySelectorAll('.nav-tab')) {
      tab.addEventListener('click', () => {
        for (const t of document.querySelectorAll('.nav-tab')) t.classList.remove('active');
        for (const p of document.querySelectorAll('.view-panel')) p.classList.remove('active');
        tab.classList.add('active');
        const panel = document.getElementById(`view-${tab.dataset.view}`);
        if (panel) panel.classList.add('active');
      });
    }

    document.getElementById('roleSelect').addEventListener('change', (ev) => {
      state.role = ev.target.value;
      loadAll();
    });
    document.getElementById('refreshBtn').addEventListener('click', () => loadAll());

    document.getElementById('importerForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const fd = new FormData(ev.target);
      try {
        await api('POST', '/api/importers', {
          eori: fd.get('eori'),
          legalName: fd.get('legalName'),
          declarantStatus: fd.get('declarantStatus'),
          holdingThresholdBps: Number(fd.get('holdingThresholdBps')),
        });
        ev.target.reset();
        showToast('EU Importer registered');
        await loadAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    document.getElementById('importForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const fd = new FormData(ev.target);
      try {
        await api('POST', '/api/imports', {
          importerId: fd.get('importerId'),
          cnCode: fd.get('cnCode'),
          installationId: fd.get('installationId') || undefined,
          reportingYear: Number(fd.get('reportingYear')),
          quarter: fd.get('quarter'),
          netMassKg: Number(fd.get('netMassKg')),
          quantityMwhMilli: Number(fd.get('netMassKg')),
          methodology: fd.get('methodology'),
          directSeeGco2ePerUnit: Number(fd.get('directSeeGco2ePerUnit')),
        });
        showToast('Import consignment recorded');
        await loadAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    document.getElementById('certForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const fd = new FormData(ev.target);
      const action = fd.get('action');
      try {
        await api('POST', `/api/certificates/${action}`, {
          importerId: fd.get('importerId'),
          quantityCertificates: Number(fd.get('quantityCertificates')),
          reportingYear: Number(fd.get('reportingYear')),
        });
        showToast(`Certificate ${action} recorded`);
        await loadAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    document.getElementById('declForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const fd = new FormData(ev.target);
      try {
        await api('POST', '/api/declarations', {
          importerId: fd.get('importerId'),
          reportingYear: Number(fd.get('reportingYear')),
          periodType: fd.get('periodType'),
          quarter: fd.get('quarter'),
        });
        showToast('CBAM declaration drafted');
        await loadAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    document.getElementById('runRadarBtn').addEventListener('click', async () => {
      try {
        const res = await api('POST', '/api/radar/run', { reportingYear: 2026 });
        document.getElementById('radarOutput').textContent = JSON.stringify(res.radarRun, null, 2);
        showToast('CBAM Posture Radar sweep sealed (CBPS1)');
        await loadAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    document.getElementById('toggleFreezeBtn').addEventListener('click', async () => {
      try {
        const nextActive = !state.overview?.globalFreezeActive;
        await api('POST', '/api/governance/freeze', {
          active: nextActive,
          reason: nextActive ? 'Manual NCA CBAM Compliance Freeze' : 'Freeze Lifted',
        });
        showToast(nextActive ? 'Global Customs Freeze Activated' : 'Global Customs Freeze Lifted');
        await loadAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    document.getElementById('rotateKekBtn').addEventListener('click', async () => {
      try {
        const res = await api('POST', '/api/vault/rotate-kek', {});
        showToast(`Vault KEK rotated to ${res.activeKekId}`);
        await loadAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    document.getElementById('rotateJwksBtn').addEventListener('click', async () => {
      try {
        const res = await api('POST', '/api/security/rotate-jwks', {});
        showToast(`JWKS rotated (${res.jwks.keys.length} active keys)`);
        await loadAll();
      } catch (err) {
        showToast(err.message);
      }
    });
  }

  document.addEventListener('DOMContentLoaded', () => {
    bindEvents();
    loadAll();
  });
})();
