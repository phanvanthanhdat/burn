'use strict';

(function initCraForgeStudio() {
  const banner = document.getElementById('statusBanner');

  function getHeaders(extra = {}) {
    const role = document.getElementById('actorRole').value;
    const actorId = document.getElementById('actorId').value.trim() || 'officer_clara';
    const headers = {
      'x-role': role,
      'x-actor-id': actorId,
      ...extra,
    };
    if (role === 'DE_MSA_LIAISON') headers['x-member-state-scope'] = 'DE';
    return headers;
  }

  async function api(method, reqPath, body) {
    const init = { method, headers: getHeaders() };
    if (body !== undefined) {
      init.headers['content-type'] = 'application/json';
      init.body = JSON.stringify(body);
    }
    const res = await fetch(reqPath, init);
    const data = await res.json();
    if (!res.ok) {
      banner.textContent = `Error (${res.status}): ${data.error || data.code || 'Request failed'}`;
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return data;
  }

  function clearEl(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function td(text) {
    const cell = document.createElement('td');
    cell.textContent = text === null || text === undefined ? '' : String(text);
    return cell;
  }

  function badge(text, cls) {
    const span = document.createElement('span');
    span.className = `badge ${cls}`;
    span.textContent = text;
    return span;
  }

  function formatEurFromCents(centsStr) {
    try {
      const euros = BigInt(centsStr || '0') / 100n;
      return `€${euros.toLocaleString('en-US')}`;
    } catch {
      return String(centsStr || '0');
    }
  }

  // Navigation
  document.querySelectorAll('.sidebar .nav-btn[data-view]').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.sidebar .nav-btn').forEach((b) => b.classList.remove('active'));
      document.querySelectorAll('.view').forEach((v) => v.classList.remove('active'));
      btn.classList.add('active');
      document.getElementById(`view-${btn.dataset.view}`).classList.add('active');
    });
  });

  async function loadOverview() {
    const data = await api('GET', '/api/overview');
    const kpis = data.kpis;
    const grid = document.getElementById('kpiGrid');
    clearEl(grid);
    const cards = [
      ['Registered PDEs', String(kpis.totalProducts)],
      ['Passing CE Gates', `${kpis.passingProducts}/${kpis.totalProducts}`],
      ['Sealed EU DoCs', String(kpis.sealedEuDocs)],
      ['Open ENISA Reports', `${kpis.openEnisaReports} (${kpis.overdueEnisaReports} overdue)`],
      ['Unpatched KEVs', String(kpis.unpatchedKevs)],
      ['Max Art. 64 Tier 1 Cap', formatEurFromCents(kpis.maxTier1FineCapEurCents)],
    ];
    for (const [label, val] of cards) {
      const card = document.createElement('div');
      card.className = 'kpi-card';
      const l = document.createElement('div');
      l.className = 'kpi-label';
      l.textContent = label;
      const v = document.createElement('div');
      v.className = 'kpi-val';
      v.textContent = val;
      card.appendChild(l);
      card.appendChild(v);
      grid.appendChild(card);
    }

    const tbody = document.getElementById('overviewGatesBody');
    clearEl(tbody);
    for (const g of data.gates || []) {
      const tr = document.createElement('tr');
      tr.appendChild(td(g.productName));
      tr.appendChild(td(g.memberState));
      tr.appendChild(td(g.riskClass));
      tr.appendChild(td(g.conformityPath));
      const decTd = document.createElement('td');
      decTd.appendChild(badge(g.decision, g.decision === 'PASS' ? 'badge-pass' : 'badge-block'));
      tr.appendChild(decTd);
      tr.appendChild(td((g.blockers || []).map((b) => b.code).join(', ') || 'None'));
      tbody.appendChild(tr);
    }
  }

  async function loadProducts() {
    const data = await api('GET', '/api/products');
    const tbody = document.getElementById('productsBody');
    clearEl(tbody);
    for (const p of data.products || []) {
      const tr = document.createElement('tr');
      tr.appendChild(td(p.id));
      tr.appendChild(td(`${p.name} (${p.modelNumber})`));
      tr.appendChild(td(`${p.eori} / ${p.memberState}`));
      tr.appendChild(td(p.classification.riskClass));
      tr.appendChild(td(`${p.support.supportPeriodMonths}m (${p.support.status})`));
      tr.appendChild(td(formatEurFromCents(p.fineExposure.tier1AnnexIAndArt14CapCents)));
      tbody.appendChild(tr);
    }
  }

  async function loadAssessments() {
    const data = await api('GET', '/api/assessments');
    const tbody = document.getElementById('assessmentsBody');
    clearEl(tbody);
    for (const a of data.assessments || []) {
      const tr = document.createElement('tr');
      tr.appendChild(td(a.id));
      tr.appendChild(td(a.productId));
      tr.appendChild(td(a.riskClass));
      tr.appendChild(td(`${a.passedCount}/${a.totalControls}`));
      const stTd = document.createElement('td');
      stTd.appendChild(badge(a.status, a.status === 'VERIFIED' ? 'badge-pass' : 'badge-warn'));
      tr.appendChild(stTd);
      const actTd = document.createElement('td');
      if (a.status !== 'VERIFIED') {
        const btn = document.createElement('button');
        btn.className = 'secondary';
        btn.type = 'button';
        btn.textContent = 'Verify (CRAS1)';
        btn.addEventListener('click', async () => {
          await api('POST', `/api/assessments/${encodeURIComponent(a.id)}/verify`, {});
          banner.textContent = `Verified Annex I assessment ${a.id} with Ed25519 CRAS1 certificate.`;
          await syncAll();
        });
        actTd.appendChild(btn);
      } else {
        actTd.textContent = `Verified by ${a.verifiedBy}`;
      }
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    }
  }

  async function loadReleases() {
    const data = await api('GET', '/api/releases');
    const tbody = document.getElementById('releasesBody');
    clearEl(tbody);
    for (const r of data.releases || []) {
      const tr = document.createElement('tr');
      tr.appendChild(td(r.id));
      tr.appendChild(td(r.productId));
      tr.appendChild(td(r.version));
      tr.appendChild(td(r.euDocNumber));
      tr.appendChild(td(`${r.sbom.format} (${r.sbom.componentCount} comps, ${r.sbom.unpatchedKevCount} KEV)`));
      const stTd = document.createElement('td');
      stTd.appendChild(badge(r.docStatus, r.docStatus === 'SEALED_CE_MARKED' ? 'badge-pass' : 'badge-warn'));
      tr.appendChild(stTd);
      const actTd = document.createElement('td');
      if (!r.locked) {
        const btn = document.createElement('button');
        btn.className = 'secondary';
        btn.type = 'button';
        btn.textContent = 'Seal EU DoC (CRDC1)';
        btn.addEventListener('click', async () => {
          await api('POST', `/api/releases/${encodeURIComponent(r.id)}/seal`, {});
          banner.textContent = `Sealed EU Declaration of Conformity ${r.euDocNumber} (CRDC1).`;
          await syncAll();
        });
        actTd.appendChild(btn);
      } else {
        actTd.textContent = `Sealed by ${r.sealedBy}`;
      }
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    }
  }

  async function loadEnisa() {
    const data = await api('GET', '/api/enisa-reports');
    const tbody = document.getElementById('enisaBody');
    clearEl(tbody);
    for (const r of data.reports || []) {
      const tr = document.createElement('tr');
      tr.appendChild(td(r.srpReference));
      tr.appendChild(td(`${r.productId} (${r.designatedCsirt})`));
      tr.appendChild(td(r.cveId || 'N/A'));
      tr.appendChild(td(r.status));
      const slaTd = document.createElement('td');
      slaTd.appendChild(badge(r.sla.slaBreached ? 'BREACHED' : 'ON_TIME', r.sla.slaBreached ? 'badge-block' : 'badge-pass'));
      tr.appendChild(slaTd);
      const actTd = document.createElement('td');
      if (!r.earlyWarningSubmittedAt) {
        const btn = document.createElement('button');
        btn.className = 'secondary';
        btn.type = 'button';
        btn.textContent = 'File 24h Early Warning';
        btn.addEventListener('click', async () => {
          await api('POST', `/api/enisa-reports/${encodeURIComponent(r.id)}/stage`, { stage: 'EARLY_WARNING_24H' });
          banner.textContent = `Filed 24h Early Warning for ${r.srpReference}.`;
          await syncAll();
        });
        actTd.appendChild(btn);
      } else {
        actTd.textContent = r.status;
      }
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    }
  }

  async function loadVaultAndInvites() {
    const vData = await api('GET', '/api/vault');
    const vBody = document.getElementById('vaultBody');
    clearEl(vBody);
    for (const d of vData.documents || []) {
      const tr = document.createElement('tr');
      tr.appendChild(td(d.id));
      tr.appendChild(td(d.productId));
      tr.appendChild(td(d.title));
      tr.appendChild(td((d.retainUntil || '').slice(0, 10)));
      tr.appendChild(td(d.legalHold ? 'LOCKED' : 'NONE'));
      tr.appendChild(td(d.status));
      vBody.appendChild(tr);
    }

    try {
      const iData = await api('GET', '/api/portal/invites');
      const iBody = document.getElementById('invitesBody');
      clearEl(iBody);
      for (const inv of iData.invites || []) {
        const tr = document.createElement('tr');
        tr.appendChild(td(inv.id));
        tr.appendChild(td(inv.productId));
        tr.appendChild(td(inv.partnerName));
        tr.appendChild(td(inv.partnerRole));
        tr.appendChild(td(inv.status));
        iBody.appendChild(tr);
      }
    } catch {
      // Role without portal:admin permission
    }
  }

  async function loadAudit() {
    const data = await api('GET', '/api/audit');
    document.getElementById('auditSummary').textContent =
      `Chain Verified: ${data.verification.valid ? 'VALID' : 'BROKEN'} | Total Entries: ${data.verification.count} | Head: ${(data.verification.headHash || '').slice(0, 16)}...`;
    const tbody = document.getElementById('auditBody');
    clearEl(tbody);
    for (const e of (data.entries || []).slice().reverse().slice(0, 25)) {
      const tr = document.createElement('tr');
      tr.appendChild(td(e.seq));
      tr.appendChild(td(e.timestamp));
      tr.appendChild(td(e.action));
      tr.appendChild(td(`${e.actorId} (${e.actorRole})`));
      tr.appendChild(td((e.hash || '').slice(0, 16)));
      tbody.appendChild(tr);
    }
  }

  async function syncAll() {
    try {
      await Promise.all([
        loadOverview(),
        loadProducts(),
        loadAssessments(),
        loadReleases(),
        loadEnisa(),
        loadVaultAndInvites(),
        loadAudit(),
      ]);
    } catch {
      // Banner already updated
    }
  }

  document.getElementById('refreshAllBtn').addEventListener('click', syncAll);
  document.getElementById('actorRole').addEventListener('change', syncAll);

  document.getElementById('runRadarBtn').addEventListener('click', async () => {
    const res = await api('POST', '/api/radar/run', { force: true });
    banner.textContent = `Posture Radar completed: ${res.radar.passingProducts}/${res.radar.totalProducts} products passing (CRPS1).`;
    await syncAll();
  });

  document.getElementById('toggleFreezeBtn').addEventListener('click', async () => {
    const ov = await api('GET', '/api/overview');
    const next = !(ov.governance && ov.governance.globalFreeze);
    await api('POST', '/api/governance/freeze', { enabled: next, reason: 'Manual MSA Hold Toggle' });
    banner.textContent = next ? 'Global Market-Surveillance Freeze ENABLED.' : 'Global Freeze LIFTED.';
    await syncAll();
  });

  document.getElementById('productForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const created = await api('POST', '/api/products', {
      name: document.getElementById('prodName').value.trim(),
      modelNumber: document.getElementById('prodModel').value.trim(),
      manufacturerName: document.getElementById('prodMfr').value.trim(),
      eori: document.getElementById('prodEori').value.trim(),
      memberState: document.getElementById('prodMs').value,
      category: document.getElementById('prodCategory').value,
      supportPeriodMonths: Number(document.getElementById('prodSupportMonths').value),
      globalTurnoverEurCents: document.getElementById('prodTurnoverCents').value.trim(),
    });
    banner.textContent = `Registered PDE ${created.id} (${created.classification.riskClass}).`;
    ev.target.reset();
    await syncAll();
  });

  document.getElementById('assessmentForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const created = await api('POST', '/api/assessments', {
      productId: document.getElementById('asmProductId').value.trim(),
      defaultAllPass: true,
      notifiedBodyId: document.getElementById('asmNbId').value.trim() || null,
      notifiedBodyCertRef: document.getElementById('asmNbCert').value.trim() || null,
      euccCertRef: document.getElementById('asmEuccRef').value.trim() || null,
    });
    banner.textContent = `Created Annex I assessment ${created.id} (${created.passedCount}/${created.totalControls}).`;
    ev.target.reset();
    await syncAll();
  });

  document.getElementById('releaseForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const created = await api('POST', '/api/releases', {
      productId: document.getElementById('relProductId').value.trim(),
      version: document.getElementById('relVersion').value.trim(),
      sbom: {
        format: document.getElementById('relSbomFormat').value,
        components: [
          {
            name: document.getElementById('relCompName').value.trim(),
            version: document.getElementById('relCompVer').value.trim(),
            purl: document.getElementById('relCompPurl').value.trim(),
            sha256: 'a'.repeat(64),
            license: 'Apache-2.0',
            vulnerabilities: [],
          },
        ],
      },
    });
    banner.textContent = `Ingested release ${created.id} (${created.euDocNumber}).`;
    ev.target.reset();
    await syncAll();
  });

  document.getElementById('enisaForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const created = await api('POST', '/api/enisa-reports', {
      productId: document.getElementById('enisaProductId').value.trim(),
      reportType: document.getElementById('enisaType').value,
      cveId: document.getElementById('enisaCve').value.trim() || null,
      title: document.getElementById('enisaTitle').value.trim(),
    });
    banner.textContent = `Opened Art. 14 ENISA SRP report ${created.srpReference}.`;
    ev.target.reset();
    await syncAll();
  });

  document.getElementById('vaultForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const doc = await api('POST', '/api/vault', {
      productId: document.getElementById('vaultProductId').value.trim(),
      title: document.getElementById('vaultTitle').value.trim(),
      content: document.getElementById('vaultContent').value.trim(),
    });
    banner.textContent = `Encrypted Technical File ${doc.id} stored with 10-year retention.`;
    ev.target.reset();
    await syncAll();
  });

  document.getElementById('rotateKekBtn').addEventListener('click', async () => {
    const res = await api('POST', '/api/vault/rotate-kek', {});
    banner.textContent = `Vault KEK rotated to v${res.kekVersion}.`;
    await syncAll();
  });

  document.getElementById('portalInviteForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const inv = await api('POST', '/api/portal/invites', {
      productId: document.getElementById('invProductId').value.trim(),
      partnerName: document.getElementById('invPartnerName').value.trim(),
      partnerRole: document.getElementById('invPartnerRole').value,
      pin: document.getElementById('invPin').value.trim(),
    });
    banner.textContent = `Issued portal invite ${inv.id} for ${inv.partnerName}.`;
    ev.target.reset();
    await syncAll();
  });

  document.getElementById('rotateKeysBtn').addEventListener('click', async () => {
    const res = await api('POST', '/api/keys/rotate', {});
    banner.textContent = `Rotated Ed25519 JWKS active key to ${res.activeKid}.`;
    await syncAll();
  });

  syncAll();
})();
