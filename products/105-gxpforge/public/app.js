'use strict';

(() => {
  const ROLE_DEFAULT_PINS = {
    gxp_adm_demo_001: '111111',
    gxp_qa_demo_002: '222222',
    gxp_csv_demo_003: '333333',
    gxp_eng_demo_004: '444444',
    gxp_site_demo_005: '555555',
    gxp_aud_demo_006: '666666',
  };

  const stateCache = {
    systems: [],
    overview: null,
  };

  const roleSelect = document.getElementById('roleSelect');
  const esigPinInput = document.getElementById('esigPinInput');
  const toastEl = document.getElementById('toast');

  function showToast(msg) {
    toastEl.textContent = String(msg);
    toastEl.classList.add('show');
    clearTimeout(showToast._t);
    showToast._t = setTimeout(() => toastEl.classList.remove('show'), 4200);
  }

  function getApiKey() {
    return roleSelect.value;
  }

  function getEsigPin() {
    return esigPinInput.value.trim();
  }

  function el(tag, text, className) {
    const node = document.createElement(tag);
    if (text !== undefined && text !== null) node.textContent = String(text);
    if (className) node.className = className;
    return node;
  }

  async function api(path, options = {}) {
    const headers = {
      'X-API-Key': getApiKey(),
      ...(options.body ? { 'Content-Type': 'application/json' } : {}),
      ...(options.headers || {}),
    };
    const res = await fetch(path, {
      method: options.method || 'GET',
      headers,
      body: options.body ? JSON.stringify(options.body) : undefined,
    });
    const text = await res.text();
    let data = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch {
      data = { raw: text };
    }
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return data;
  }

  function populateSystemSelects(systems) {
    const ids = [
      'controlSystemFilter',
      'protocolSystemSelect',
      'capaSystemSelect',
      'changeSystemSelect',
      'reviewSystemSelect',
      'supplierSystemSelect',
      'vaultSystemSelect',
      'inviteSystemSelect',
    ];
    for (const id of ids) {
      const sel = document.getElementById(id);
      if (!sel) continue;
      const prev = sel.value;
      const frag = document.createDocumentFragment();
      for (const s of systems) {
        const opt = document.createElement('option');
        opt.value = s.id;
        opt.textContent = `${s.name} (${s.siteScope})`;
        frag.appendChild(opt);
      }
      sel.replaceChildren(frag);
      if (prev && systems.some((s) => s.id === prev)) sel.value = prev;
    }
  }

  function formatCents(centsStr) {
    const v = BigInt(centsStr || '0');
    const dollars = v / 100n;
    const cents = v % 100n;
    return `$${dollars.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',')}.${cents.toString().padStart(2, '0')}`;
  }

  async function loadOverview() {
    const data = await api('/api/overview');
    stateCache.overview = data;

    const kpiFrag = document.createDocumentFragment();
    const kpiItems = [
      ['Registered Systems', data.kpis.totalSystems],
      ['Validated PASS', data.kpis.validatedPassSystems],
      ['Blocked Systems', data.kpis.blockedSystems],
      ['QA-Approved Protocols', `${data.kpis.approvedProtocols}/${data.kpis.totalProtocols}`],
      ['Open CAPAs', data.kpis.openCapas],
      ['Regulatory Exposure', formatCents(data.kpis.totalExposureCents)],
    ];
    for (const [label, val] of kpiItems) {
      const card = el('div', '', 'card');
      card.appendChild(el('div', label, 'kpi-label'));
      card.appendChild(el('div', val, 'kpi-val'));
      kpiFrag.appendChild(card);
    }
    document.getElementById('overviewKpis').replaceChildren(kpiFrag);

    const tbody = document.getElementById('overviewGatesBody');
    const rows = document.createDocumentFragment();
    for (const g of data.gates || []) {
      const tr = document.createElement('tr');
      tr.appendChild(el('td', `${g.systemName} (${g.systemId})`));
      tr.appendChild(el('td', `${g.gxpDomain} / ${g.gampCategory} / ${g.csaAssuranceRigor}`));
      tr.appendChild(el('td', g.siteScope));
      tr.appendChild(el('td', `${g.readinessPct}%`));

      const gateTd = document.createElement('td');
      gateTd.appendChild(el('span', g.decision, `badge ${g.decision === 'PASS' ? 'pass' : 'blocked'}`));
      tr.appendChild(gateTd);

      tr.appendChild(el('td', g.exposure.totalExposureUsd));

      const actTd = document.createElement('td');
      const certBtn = el('button', 'Certify VSR (GXVS1)', '');
      certBtn.type = 'button';
      certBtn.addEventListener('click', async () => {
        try {
          await api(`/api/systems/${encodeURIComponent(g.systemId)}/certify-vsr`, {
            method: 'POST',
            body: { esigPin: getEsigPin(), signatureMeaning: 'RELEASED_FOR_GXP_USE' },
          });
          showToast(`VSR certified (GXVS1) for ${g.systemName}`);
          await refreshAll();
        } catch (err) {
          showToast(err.message);
        }
      });
      const htmlBtn = el('button', 'A4 VSR HTML', 'secondary');
      htmlBtn.type = 'button';
      htmlBtn.style.marginLeft = '6px';
      htmlBtn.addEventListener('click', () => {
        window.open(`/api/exports/systems/${encodeURIComponent(g.systemId)}/vsr.html?apiKey=${encodeURIComponent(getApiKey())}`, '_blank');
      });
      actTd.appendChild(certBtn);
      actTd.appendChild(htmlBtn);
      tr.appendChild(actTd);

      rows.appendChild(tr);
    }
    tbody.replaceChildren(rows);
  }

  async function loadSystemsAndControls() {
    const sysData = await api('/api/systems');
    stateCache.systems = sysData.systems || [];
    populateSystemSelects(stateCache.systems);

    const selectedSystemId = document.getElementById('controlSystemFilter').value;
    const ctlQuery = selectedSystemId ? `?systemId=${encodeURIComponent(selectedSystemId)}` : '';
    const ctlData = await api('/api/controls' + ctlQuery);
    const rows = document.createDocumentFragment();
    for (const c of ctlData.controls || []) {
      const tr = document.createElement('tr');
      tr.appendChild(el('td', c.code));
      tr.appendChild(el('td', c.regulation));
      tr.appendChild(el('td', c.alcoaPillar));
      tr.appendChild(el('td', c.title));

      const stTd = document.createElement('td');
      const cls = c.status === 'IMPLEMENTED' ? 'pass' : c.status === 'WAIVED' ? 'info' : 'warn';
      stTd.appendChild(el('span', c.status, `badge ${cls}`));
      tr.appendChild(stTd);

      const actTd = document.createElement('td');
      if (c.status !== 'IMPLEMENTED') {
        const btn = el('button', 'Mark Implemented', 'secondary');
        btn.type = 'button';
        btn.addEventListener('click', async () => {
          try {
            await api(`/api/controls/${encodeURIComponent(c.id)}`, {
              method: 'PATCH',
              body: { status: 'IMPLEMENTED', evidenceRef: `QA-VERIFIED-${c.code}` },
            });
            showToast(`Control ${c.code} marked IMPLEMENTED`);
            await refreshAll();
          } catch (err) {
            showToast(err.message);
          }
        });
        actTd.appendChild(btn);
      } else {
        actTd.appendChild(el('span', 'Verified', 'badge pass'));
      }
      tr.appendChild(actTd);
      rows.appendChild(tr);
    }
    document.getElementById('controlsTableBody').replaceChildren(rows);
  }

  async function loadProtocols() {
    const data = await api('/api/protocols');
    const rows = document.createDocumentFragment();
    for (const p of data.protocols || []) {
      const tr = document.createElement('tr');
      tr.appendChild(el('td', p.protocolNumber));
      tr.appendChild(el('td', p.systemId));
      tr.appendChild(el('td', p.phase));
      tr.appendChild(el('td', `${p.summary ? p.summary.passRatePct : '0.00'}%`));
      tr.appendChild(el('td', p.summary ? p.summary.executionStatus : 'DRAFT'));
      tr.appendChild(el('td', p.qaApproved ? `Approved by ${p.qaApprovedBy}` : 'Pending QA'));

      const actTd = document.createElement('td');
      if (!p.qaApproved) {
        const btn = el('button', 'QA Sign-Off (GXPR1)', '');
        btn.type = 'button';
        btn.addEventListener('click', async () => {
          try {
            await api(`/api/protocols/${encodeURIComponent(p.id)}/approve`, {
              method: 'POST',
              body: { esigPin: getEsigPin(), signatureMeaning: 'QA_APPROVED' },
            });
            showToast(`Protocol ${p.protocolNumber} QA-approved (GXPR1)`);
            await refreshAll();
          } catch (err) {
            showToast(err.message);
          }
        });
        actTd.appendChild(btn);
      } else {
        actTd.appendChild(el('span', 'GXPR1 Signed', 'badge pass'));
      }
      tr.appendChild(actTd);
      rows.appendChild(tr);
    }
    document.getElementById('protocolsTableBody').replaceChildren(rows);
  }

  async function loadCapasAndChanges() {
    const [capaData, chgData] = await Promise.all([api('/api/capas'), api('/api/changes')]);

    const cRows = document.createDocumentFragment();
    for (const c of capaData.capas || []) {
      const tr = document.createElement('tr');
      tr.appendChild(el('td', c.id));
      tr.appendChild(el('td', c.systemId));
      tr.appendChild(el('td', c.severity));
      tr.appendChild(el('td', c.title));
      tr.appendChild(el('td', c.effectivenessVerified ? 'VERIFIED' : 'PENDING'));
      tr.appendChild(el('td', c.status));

      const actTd = document.createElement('td');
      if (c.status !== 'CLOSED') {
        const closeBtn = el('button', 'QA Close (GXCP1)', '');
        closeBtn.type = 'button';
        closeBtn.addEventListener('click', async () => {
          try {
            await api(`/api/capas/${encodeURIComponent(c.id)}/close`, {
              method: 'POST',
              body: { esigPin: getEsigPin(), signatureMeaning: 'CAPA_EFFECTIVENESS_VERIFIED' },
            });
            showToast(`CAPA ${c.id} closed (GXCP1)`);
            await refreshAll();
          } catch (err) {
            showToast(err.message);
          }
        });
        actTd.appendChild(closeBtn);
      } else {
        actTd.appendChild(el('span', 'GXCP1 Closed', 'badge pass'));
      }
      tr.appendChild(actTd);
      cRows.appendChild(tr);
    }
    document.getElementById('capasTableBody').replaceChildren(cRows);

    const chRows = document.createDocumentFragment();
    for (const ch of chgData.changes || []) {
      const tr = document.createElement('tr');
      tr.appendChild(el('td', ch.id));
      tr.appendChild(el('td', ch.systemId));
      tr.appendChild(el('td', ch.changeType));
      tr.appendChild(el('td', ch.title));
      tr.appendChild(el('td', ch.status));

      const actTd = document.createElement('td');
      if (ch.status !== 'APPROVED_RELEASED') {
        const btn = el('button', 'Approve (GXCC1)', '');
        btn.type = 'button';
        btn.addEventListener('click', async () => {
          try {
            await api(`/api/changes/${encodeURIComponent(ch.id)}/approve`, {
              method: 'POST',
              body: { esigPin: getEsigPin(), signatureMeaning: 'CHANGE_APPROVED' },
            });
            showToast(`Change ${ch.id} approved (GXCC1)`);
            await refreshAll();
          } catch (err) {
            showToast(err.message);
          }
        });
        actTd.appendChild(btn);
      } else {
        actTd.appendChild(el('span', 'GXCC1 Released', 'badge pass'));
      }
      tr.appendChild(actTd);
      chRows.appendChild(tr);
    }
    document.getElementById('changesTableBody').replaceChildren(chRows);
  }

  async function loadReviewsAndSuppliers() {
    const [revData, supData] = await Promise.all([api('/api/periodic-reviews'), api('/api/supplier-audits')]);

    const rRows = document.createDocumentFragment();
    for (const r of revData.periodicReviews || []) {
      const tr = document.createElement('tr');
      tr.appendChild(el('td', r.id));
      tr.appendChild(el('td', r.systemId));
      tr.appendChild(el('td', r.reviewPeriodLabel));
      tr.appendChild(el('td', (r.nextDueAt || '').slice(0, 10)));
      tr.appendChild(el('td', r.status));
      const actTd = document.createElement('td');
      if (r.status !== 'CERTIFIED_VALIDATED') {
        const btn = el('button', 'Certify (GXRV1)', '');
        btn.type = 'button';
        btn.addEventListener('click', async () => {
          try {
            await api(`/api/periodic-reviews/${encodeURIComponent(r.id)}/certify`, {
              method: 'POST',
              body: { esigPin: getEsigPin(), signatureMeaning: 'PERIODIC_REVIEW_CERTIFIED' },
            });
            showToast(`Periodic review ${r.id} certified (GXRV1)`);
            await refreshAll();
          } catch (err) {
            showToast(err.message);
          }
        });
        actTd.appendChild(btn);
      } else {
        actTd.appendChild(el('span', 'GXRV1 Certified', 'badge pass'));
      }
      tr.appendChild(actTd);
      rRows.appendChild(tr);
    }
    document.getElementById('reviewsTableBody').replaceChildren(rRows);

    const sRows = document.createDocumentFragment();
    for (const a of supData.supplierAudits || []) {
      const tr = document.createElement('tr');
      tr.appendChild(el('td', a.id));
      tr.appendChild(el('td', a.systemId));
      tr.appendChild(el('td', a.supplierName));
      tr.appendChild(el('td', a.outcome));
      tr.appendChild(el('td', (a.expiresAt || '').slice(0, 10)));
      tr.appendChild(el('td', a.status));
      const actTd = document.createElement('td');
      if (a.status !== 'APPROVED_QUALIFIED') {
        const btn = el('button', 'Qualify (GXSA1)', '');
        btn.type = 'button';
        btn.addEventListener('click', async () => {
          try {
            await api(`/api/supplier-audits/${encodeURIComponent(a.id)}/certify`, {
              method: 'POST',
              body: { esigPin: getEsigPin(), signatureMeaning: 'SUPPLIER_QUALIFIED' },
            });
            showToast(`Supplier ${a.supplierName} qualified (GXSA1)`);
            await refreshAll();
          } catch (err) {
            showToast(err.message);
          }
        });
        actTd.appendChild(btn);
      } else {
        actTd.appendChild(el('span', 'GXSA1 Qualified', 'badge pass'));
      }
      tr.appendChild(actTd);
      sRows.appendChild(tr);
    }
    document.getElementById('suppliersTableBody').replaceChildren(sRows);
  }

  async function loadVaultAndPortal() {
    const vData = await api('/api/vault');
    const vRows = document.createDocumentFragment();
    for (const d of vData.documents || []) {
      const tr = document.createElement('tr');
      tr.appendChild(el('td', d.id));
      tr.appendChild(el('td', d.systemId));
      tr.appendChild(el('td', d.title));
      tr.appendChild(el('td', `v${d.kekVersionAtWrite}`));
      tr.appendChild(el('td', (d.retainUntil || '').slice(0, 10)));
      tr.appendChild(el('td', d.legalHold ? `${d.status} (HOLD)` : d.status));

      const actTd = document.createElement('td');
      const decBtn = el('button', 'Decrypt', 'secondary');
      decBtn.type = 'button';
      decBtn.addEventListener('click', async () => {
        try {
          const out = await api(`/api/vault/${encodeURIComponent(d.id)}/decrypt`, { method: 'POST' });
          showToast(`Verified SHA-256: ${out.sha256.slice(0, 16)}... (${out.sizeBytes} bytes)`);
        } catch (err) {
          showToast(err.message);
        }
      });
      actTd.appendChild(decBtn);
      tr.appendChild(actTd);
      vRows.appendChild(tr);
    }
    document.getElementById('vaultTableBody').replaceChildren(vRows);

    try {
      const pData = await api('/api/portal/invites');
      const iRows = document.createDocumentFragment();
      for (const inv of pData.invites || []) {
        const tr = document.createElement('tr');
        tr.appendChild(el('td', inv.id));
        tr.appendChild(el('td', inv.systemId));
        tr.appendChild(el('td', inv.inspectorRole));
        tr.appendChild(el('td', inv.inspectorOrg));
        tr.appendChild(el('td', inv.status));
        const actTd = document.createElement('td');
        if (inv.status === 'ACTIVE') {
          const btn = el('button', 'Revoke', 'danger');
          btn.type = 'button';
          btn.addEventListener('click', async () => {
            try {
              await api(`/api/portal/invites/${encodeURIComponent(inv.id)}/revoke`, { method: 'POST' });
              showToast(`Invite ${inv.id} revoked`);
              await loadVaultAndPortal();
            } catch (err) {
              showToast(err.message);
            }
          });
          actTd.appendChild(btn);
        } else {
          actTd.appendChild(el('span', 'Revoked', 'badge blocked'));
        }
        tr.appendChild(actTd);
        iRows.appendChild(tr);
      }
      document.getElementById('invitesTableBody').replaceChildren(iRows);
    } catch {
      document.getElementById('invitesTableBody').replaceChildren(
        el('tr', 'Portal admin requires QA_VALIDATION_LEAD / SYSTEM_OWNER_CSV / ADMIN role')
      );
    }
  }

  async function loadGovernanceAndAudit() {
    const jwksRes = await fetch('/.well-known/jwks.json');
    const jwks = await jwksRes.json();
    const activeKey = (jwks.keys || []).find((k) => k.status === 'ACTIVE');
    document.getElementById('jwksSummary').textContent =
      `Active Ed25519 Key: ${activeKey ? activeKey.kid : 'none'} | Total JWKS Keys: ${(jwks.keys || []).length}`;

    try {
      const whData = await api('/api/webhooks');
      const wRows = document.createDocumentFragment();
      for (const ep of whData.endpoints || []) {
        const tr = document.createElement('tr');
        tr.appendChild(el('td', ep.id));
        tr.appendChild(el('td', ep.name));
        tr.appendChild(el('td', ep.url));
        tr.appendChild(el('td', ep.active ? 'ACTIVE' : 'INACTIVE'));
        const actTd = document.createElement('td');
        const rotBtn = el('button', 'Rotate Secret', 'secondary');
        rotBtn.type = 'button';
        rotBtn.addEventListener('click', async () => {
          try {
            await api(`/api/webhooks/${encodeURIComponent(ep.id)}/rotate-secret`, { method: 'POST', body: {} });
            showToast(`Rotated secret for ${ep.id}`);
          } catch (err) {
            showToast(err.message);
          }
        });
        actTd.appendChild(rotBtn);
        tr.appendChild(actTd);
        wRows.appendChild(tr);
      }
      document.getElementById('webhooksTableBody').replaceChildren(wRows);
    } catch {
      document.getElementById('webhooksTableBody').replaceChildren();
    }

    const auditData = await api('/api/audit');
    const banner = document.getElementById('auditChainBanner');
    banner.replaceChildren(
      el(
        'span',
        auditData.integrity.valid
          ? `SHA-256 Chain VALID (${auditData.integrity.count} immutable entries)`
          : 'AUDIT CHAIN TAMPERED',
        `badge ${auditData.integrity.valid ? 'pass' : 'blocked'}`
      )
    );
    const aRows = document.createDocumentFragment();
    for (const e of (auditData.entries || []).slice(0, 40)) {
      const tr = document.createElement('tr');
      tr.appendChild(el('td', e.seq));
      tr.appendChild(el('td', e.timestamp));
      tr.appendChild(el('td', e.action));
      tr.appendChild(el('td', e.actorName || e.actorId));
      tr.appendChild(el('td', e.actorRole));
      tr.appendChild(el('td', e.siteScope));
      tr.appendChild(el('td', (e.hash || '').slice(0, 14) + '...'));
      aRows.appendChild(tr);
    }
    document.getElementById('auditTableBody').replaceChildren(aRows);
  }

  async function refreshAll() {
    try {
      await loadOverview();
      await loadSystemsAndControls();
      await loadProtocols();
      await loadCapasAndChanges();
      await loadReviewsAndSuppliers();
      await loadVaultAndPortal();
      await loadGovernanceAndAudit();
    } catch (err) {
      showToast(err.message);
    }
  }

  // Navigation
  document.querySelectorAll('.nav-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));
      document.querySelectorAll('.view').forEach((v) => v.classList.remove('active'));
      btn.classList.add('active');
      document.getElementById(`view-${btn.dataset.view}`).classList.add('active');
    });
  });

  roleSelect.addEventListener('change', () => {
    esigPinInput.value = ROLE_DEFAULT_PINS[roleSelect.value] || '';
    refreshAll();
  });
  document.getElementById('refreshAllBtn').addEventListener('click', refreshAll);
  document.getElementById('controlSystemFilter').addEventListener('change', loadSystemsAndControls);

  document.getElementById('runRadarBtn').addEventListener('click', async () => {
    try {
      await api('/api/radar/run', { method: 'POST', body: { force: true } });
      showToast('24h Posture Radar executed (GXPS1 signed)');
      await refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('toggleFreezeBtn').addEventListener('click', async () => {
    try {
      const current = Boolean(stateCache.overview && stateCache.overview.inspectionFreeze && stateCache.overview.inspectionFreeze.active);
      await api('/api/governance/freeze', {
        method: 'POST',
        body: { active: !current, reason: !current ? 'FDA Form 483 / EMA Unannounced Inspection' : null },
      });
      showToast(!current ? 'FDA/EMA Inspection Freeze ENABLED' : 'Inspection Freeze CLEARED');
      await refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('createSystemForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      await api('/api/systems', {
        method: 'POST',
        body: {
          name: fd.get('name'),
          version: fd.get('version'),
          siteScope: fd.get('siteScope'),
          gxpDomain: fd.get('gxpDomain'),
          gampCategory: fd.get('gampCategory'),
          fdaFei: fd.get('fdaFei'),
          dunsNumber: fd.get('dunsNumber'),
          eudraSiteId: fd.get('eudraSiteId'),
          directPatientSafetyImpact: fd.get('directPatientSafetyImpact') === 'on',
          directProductQualityImpact: fd.get('directProductQualityImpact') === 'on',
          cloudSaasVendor: fd.get('cloudSaasVendor') === 'on',
        },
      });
      showToast('GxP system registered with 24 seeded controls');
      ev.target.reset();
      await refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('createProtocolForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      await api('/api/protocols', {
        method: 'POST',
        body: {
          systemId: fd.get('systemId'),
          phase: fd.get('phase'),
          protocolNumber: fd.get('protocolNumber'),
          title: fd.get('title'),
          testCases: [
            {
              tcId: 'TC-001',
              ursId: 'URS-001',
              description: 'Verify GxP acceptance criteria',
              expectedResult: 'Meets 21 CFR Part 11 / Annex 11 requirements',
              actualResult: 'Verified with objective evidence',
              stepStatus: 'PASS',
            },
          ],
        },
      });
      showToast('Validation protocol created');
      ev.target.reset();
      await refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('createCapaForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      await api('/api/capas', {
        method: 'POST',
        body: {
          systemId: fd.get('systemId'),
          severity: fd.get('severity'),
          title: fd.get('title'),
          rootCauseSummary: fd.get('rootCauseSummary'),
          correctiveAction: fd.get('correctiveAction'),
          effectivenessEvidence: fd.get('effectivenessEvidence'),
          effectivenessVerified: Boolean(fd.get('effectivenessEvidence')),
        },
      });
      showToast('Deviation/CAPA logged');
      ev.target.reset();
      await refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('createChangeForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      await api('/api/changes', {
        method: 'POST',
        body: {
          systemId: fd.get('systemId'),
          changeType: fd.get('changeType'),
          title: fd.get('title'),
          linkedProtocolId: fd.get('linkedProtocolId') || null,
        },
      });
      showToast('Change control submitted');
      ev.target.reset();
      await refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('createReviewForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      await api('/api/periodic-reviews', {
        method: 'POST',
        body: {
          systemId: fd.get('systemId'),
          reviewPeriodLabel: fd.get('reviewPeriodLabel'),
          summaryNotes: fd.get('summaryNotes'),
        },
      });
      showToast('Periodic review recorded');
      await refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('createSupplierForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      await api('/api/supplier-audits', {
        method: 'POST',
        body: {
          systemId: fd.get('systemId'),
          supplierName: fd.get('supplierName'),
          outcome: fd.get('outcome'),
          qualityAgreementSigned: true,
        },
      });
      showToast('Supplier qualification audit logged');
      ev.target.reset();
      await refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('createVaultForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      await api('/api/vault', {
        method: 'POST',
        body: {
          systemId: fd.get('systemId'),
          docType: fd.get('docType'),
          title: fd.get('title'),
          content: fd.get('content'),
        },
      });
      showToast('Evidence encrypted in 10-year AES-256-GCM Vault');
      ev.target.reset();
      await refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('rotateKekBtn').addEventListener('click', async () => {
    try {
      const out = await api('/api/vault/rotate-kek', { method: 'POST' });
      showToast(`Vault KEK rotated to v${out.kekVersion} (${out.rewrappedDeks} DEKs rewrapped)`);
      await loadVaultAndPortal();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('createInviteForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      const out = await api('/api/portal/invites', {
        method: 'POST',
        body: {
          systemId: fd.get('systemId'),
          inspectorRole: fd.get('inspectorRole'),
          inspectorOrg: fd.get('inspectorOrg'),
          pin: fd.get('pin'),
        },
      });
      showToast(`Scoped inspector invite issued: ${out.id}`);
      await loadVaultAndPortal();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('rotateKeysBtn').addEventListener('click', async () => {
    try {
      const out = await api('/api/keys/rotate', { method: 'POST' });
      showToast(`Ed25519 signing key rotated: ${out.activeKid}`);
      await loadGovernanceAndAudit();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('createWebhookForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      await api('/api/webhooks', {
        method: 'POST',
        body: { name: fd.get('name'), url: fd.get('url') },
      });
      showToast('Webhook registered');
      ev.target.reset();
      await loadGovernanceAndAudit();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('exportRtmBtn').addEventListener('click', () => {
    window.open(`/api/exports/rtm.csv?apiKey=${encodeURIComponent(getApiKey())}`, '_blank');
  });
  document.getElementById('exportCapasBtn').addEventListener('click', () => {
    window.open(`/api/exports/capas.csv?apiKey=${encodeURIComponent(getApiKey())}`, '_blank');
  });
  document.getElementById('exportAuditBtn').addEventListener('click', () => {
    window.open(`/api/exports/audit.csv?apiKey=${encodeURIComponent(getApiKey())}`, '_blank');
  });

  refreshAll();
})();
