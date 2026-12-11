'use strict';

(function initHipaaForgeStudio() {
  const apiKeySelect = document.getElementById('apiKeySelect');
  const statusBanner = document.getElementById('statusBanner');
  let currentEntities = [];
  let currentFreezeActive = false;
  let sse = null;

  function getApiKey() {
    return apiKeySelect.value;
  }

  function showBanner(msg, type = 'ok') {
    statusBanner.textContent = msg;
    statusBanner.className = `banner ${type}`;
  }

  async function api(method, url, body = undefined) {
    const headers = { 'X-API-Key': getApiKey() };
    let payload;
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      payload = JSON.stringify(body);
    }
    const res = await fetch(url, { method, headers, body: payload });
    const text = await res.text();
    let data;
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

  function el(tag, text, className = '') {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function pill(text, kind) {
    return el('span', text, `pill pill-${kind}`);
  }

  function populateEntitySelects(entities) {
    const selectIds = [
      'controlEntitySelect',
      'riskEntityId',
      'baaEntityId',
      'breachEntityId',
      'accessEntityId',
      'drillEntityId',
      'waiverEntityId',
      'vaultEntityId',
      'inviteEntityId',
    ];
    for (const id of selectIds) {
      const sel = document.getElementById(id);
      if (!sel) continue;
      const prev = sel.value;
      sel.replaceChildren();
      for (const ent of entities) {
        const opt = document.createElement('option');
        opt.value = ent.id;
        opt.textContent = `${ent.name} (${ent.entityScope})`;
        sel.appendChild(opt);
      }
      if (prev && entities.some((e) => e.id === prev)) {
        sel.value = prev;
      }
    }
  }

  async function loadOverview() {
    const data = await api('GET', '/api/overview');
    currentFreezeActive = Boolean(data.globalFreeze && data.globalFreeze.active);
    const kpiGrid = document.getElementById('kpiGrid');
    kpiGrid.replaceChildren();
    const cards = [
      ['HIPAA Entities', data.kpis.entitiesTotal, `${data.kpis.entitiesPassingGate} PASS / ${data.kpis.entitiesBlocked} BLOCKED`],
      ['Open SRA Risks', data.kpis.openRisks, `Budget: $${(Number(data.kpis.openRemediationBudgetCents) / 100).toFixed(2)}`],
      ['Executed BAAs', data.kpis.executedBaas, `${data.kpis.pendingBaas} Pending / Gap`],
      ['Open >=500 Breaches', data.kpis.activeMajorBreaches500Plus, 'HHS OCR 60-Day Clock'],
      ['72h Restore Drills', data.kpis.certified72hDrills, '2025 NPRM Certified'],
      ['6-Yr Vault Artifacts', data.kpis.vaultDocuments, currentFreezeActive ? 'OCR FREEZE ACTIVE' : 'AES-256-GCM AAD'],
    ];
    for (const [label, value, sub] of cards) {
      const c = el('div', '', 'card');
      c.append(el('div', label, 'kpi-label'), el('div', value, 'kpi-value'), el('div', sub, 'kpi-sub'));
      kpiGrid.appendChild(c);
    }

    const tbody = document.getElementById('overviewGatesBody');
    tbody.replaceChildren();
    for (const g of data.gates) {
      const tr = document.createElement('tr');
      const gateCell = document.createElement('td');
      gateCell.appendChild(pill(g.decision, g.decision === 'PASS' ? 'pass' : 'fail'));
      tr.append(
        el('td', g.entityName),
        el('td', g.entityType),
        el('td', g.entityScope),
        el('td', `${g.readinessPct}%`),
        el('td', `${g.nprmReadinessPct}%`),
        gateCell,
        el('td', g.blockers.map((b) => b.code).join(', ') || 'None')
      );
      tbody.appendChild(tr);
    }
  }

  async function loadEntitiesAndControls() {
    const res = await api('GET', '/api/entities');
    currentEntities = res.entities || [];
    populateEntitySelects(currentEntities);
    const selectedId = document.getElementById('controlEntitySelect').value || (currentEntities[0] && currentEntities[0].id);
    if (!selectedId) return;
    const evalData = await api('GET', `/api/entities/${encodeURIComponent(selectedId)}/controls`);
    const tbody = document.getElementById('controlsTableBody');
    tbody.replaceChildren();
    for (const ctrl of evalData.controls) {
      const tr = document.createElement('tr');
      const stCell = document.createElement('td');
      stCell.appendChild(pill(ctrl.status, ctrl.compliant ? 'pass' : 'warn'));
      const actCell = document.createElement('td');
      const btn = el('button', ctrl.compliant ? 'Mark Non-Compliant' : 'Mark Implemented', 'secondary');
      btn.addEventListener('click', async () => {
        try {
          await api('PUT', `/api/entities/${encodeURIComponent(selectedId)}/controls/${encodeURIComponent(ctrl.id)}`, {
            status: ctrl.compliant ? 'NON_COMPLIANT' : 'IMPLEMENTED',
            evidenceRef: ctrl.compliant ? '' : `STUDIO-VERIFIED-${Date.now()}`,
          });
          showBanner(`Updated ${ctrl.id}`);
          await refreshAll();
        } catch (err) {
          showBanner(err.message, 'error');
        }
      });
      actCell.appendChild(btn);
      tr.append(
        el('td', ctrl.id, 'mono'),
        el('td', ctrl.family),
        el('td', ctrl.title),
        el('td', ctrl.nprmMandatory ? 'MANDATORY' : 'STANDARD'),
        stCell,
        actCell
      );
      tbody.appendChild(tr);
    }
  }

  async function loadRisks() {
    const data = await api('GET', '/api/risks');
    const tbody = document.getElementById('risksTableBody');
    tbody.replaceChildren();
    for (const r of data.risks || []) {
      const tr = document.createElement('tr');
      const sevCell = document.createElement('td');
      sevCell.appendChild(pill(`${r.severity} (${r.riskScore}/25)`, r.severity === 'LOW' ? 'info' : 'fail'));
      const actCell = document.createElement('td');
      if (r.status !== 'CLOSED') {
        const btn = el('button', 'Close (HPRM1)', 'secondary');
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/risks/${encodeURIComponent(r.id)}/close`, {
              remediationEvidenceRef: `REMEDIATED-${Date.now()}`,
            });
            showBanner(`Closed risk ${r.id} with HPRM1 certificate`);
            await refreshAll();
          } catch (err) {
            showBanner(err.message, 'error');
          }
        });
        actCell.appendChild(btn);
      } else {
        actCell.textContent = 'Certified';
      }
      tr.append(
        el('td', r.id, 'mono'),
        el('td', r.entityId),
        el('td', r.assetName),
        el('td', r.title),
        sevCell,
        el('td', String(r.statutoryDueDate || '').slice(0, 10)),
        el('td', r.status),
        actCell
      );
      tbody.appendChild(tr);
    }
  }

  async function loadBaas() {
    const data = await api('GET', '/api/baas');
    const tbody = document.getElementById('baasTableBody');
    tbody.replaceChildren();
    for (const b of data.baas || []) {
      const tr = document.createElement('tr');
      const clsCell = document.createElement('td');
      clsCell.appendChild(pill(b.clausesCompliant ? 'COMPLIANT' : 'GAP', b.clausesCompliant ? 'pass' : 'fail'));
      const actCell = document.createElement('td');
      if (b.status !== 'EXECUTED') {
        const btn = el('button', 'Execute (HPBA1)', 'secondary');
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/baas/${encodeURIComponent(b.id)}/execute`, {
              counterpartySignatory: 'Counterparty General Counsel',
            });
            showBanner(`Executed BAA ${b.id} with HPBA1 certificate`);
            await refreshAll();
          } catch (err) {
            showBanner(err.message, 'error');
          }
        });
        actCell.appendChild(btn);
      } else {
        actCell.textContent = 'Executed';
      }
      tr.append(
        el('td', b.id, 'mono'),
        el('td', b.entityId),
        el('td', b.counterpartyName),
        el('td', b.relationshipRole),
        el('td', `${b.breachNoticeHours}h`),
        clsCell,
        el('td', b.status),
        actCell
      );
      tbody.appendChild(tr);
    }
  }

  async function loadBreaches() {
    const data = await api('GET', '/api/breaches');
    const tbody = document.getElementById('breachesTableBody');
    tbody.replaceChildren();
    for (const b of data.breaches || []) {
      const tr = document.createElement('tr');
      const detCell = document.createElement('td');
      detCell.appendChild(
        pill(
          `${b.determination} (${b.compromiseProbabilityScore})`,
          b.determination === 'REPORTABLE_BREACH' ? 'fail' : 'pass'
        )
      );
      const actCell = document.createElement('td');
      if (!b.certifiedAt) {
        const btn = el('button', 'Certify (HPBR1)', 'secondary');
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/breaches/${encodeURIComponent(b.id)}/certify`, {
              hhsOcrTrackingNumber: `OCR-2026-${Date.now().toString().slice(-5)}`,
              mediaNotified: true,
              individualsNotified: true,
            });
            showBanner(`Certified breach ${b.id} with HPBR1 certificate`);
            await refreshAll();
          } catch (err) {
            showBanner(err.message, 'error');
          }
        });
        actCell.appendChild(btn);
      } else {
        actCell.textContent = 'Certified';
      }
      tr.append(
        el('td', b.id, 'mono'),
        el('td', b.incidentTitle),
        el('td', b.individualsAffected),
        detCell,
        el('td', String(b.hhsOcrNoticeDeadline || '').slice(0, 10)),
        el('td', `$${(Number(b.estimatedMaxPenaltyCents || 0) / 100).toLocaleString()}`),
        el('td', b.status),
        actCell
      );
      tbody.appendChild(tr);
    }
  }

  async function loadOps() {
    const [acrData, drlData, wvrData] = await Promise.all([
      api('GET', '/api/access-reviews'),
      api('GET', '/api/restore-drills'),
      api('GET', '/api/waivers'),
    ]);

    const acrBody = document.getElementById('accessTableBody');
    acrBody.replaceChildren();
    for (const a of acrData.accessReviews || []) {
      const tr = document.createElement('tr');
      const act = document.createElement('td');
      if (a.status !== 'ATTESTED') {
        const btn = el('button', 'Attest (HPMN1)', 'secondary');
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/access-reviews/${encodeURIComponent(a.id)}/attest`, {});
            showBanner(`Attested access review ${a.id}`);
            await refreshAll();
          } catch (err) {
            showBanner(err.message, 'error');
          }
        });
        act.appendChild(btn);
      } else {
        act.textContent = 'Attested';
      }
      tr.append(
        el('td', a.id, 'mono'),
        el('td', a.reviewPeriod),
        el('td', `${a.terminatedWithin24hPct}%`),
        el('td', `${a.mfaEnforcedPct}%`),
        el('td', a.compliant ? 'YES' : 'NO'),
        el('td', a.status),
        act
      );
      acrBody.appendChild(tr);
    }

    const drlBody = document.getElementById('drillsTableBody');
    drlBody.replaceChildren();
    for (const d of drlData.restoreDrills || []) {
      const tr = document.createElement('tr');
      const act = document.createElement('td');
      if (d.status !== 'CERTIFIED') {
        const btn = el('button', 'Certify (HPDR1)', 'secondary');
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/restore-drills/${encodeURIComponent(d.id)}/certify`, {});
            showBanner(`Certified restore drill ${d.id}`);
            await refreshAll();
          } catch (err) {
            showBanner(err.message, 'error');
          }
        });
        act.appendChild(btn);
      } else {
        act.textContent = 'Certified';
      }
      tr.append(
        el('td', d.id, 'mono'),
        el('td', d.systemName),
        el('td', `${d.actualRtoHours}h`),
        el('td', d.compliant ? 'YES' : 'NO'),
        el('td', d.status),
        act
      );
      drlBody.appendChild(tr);
    }

    const wvrBody = document.getElementById('waiversTableBody');
    wvrBody.replaceChildren();
    for (const w of wvrData.waivers || []) {
      const tr = document.createElement('tr');
      const act = document.createElement('td');
      if (w.status !== 'APPROVED') {
        const btn = el('button', 'Approve (HPWA1)', 'secondary');
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/waivers/${encodeURIComponent(w.id)}/approve`, {});
            showBanner(`Approved compensating waiver ${w.id}`);
            await refreshAll();
          } catch (err) {
            showBanner(err.message, 'error');
          }
        });
        act.appendChild(btn);
      } else {
        act.textContent = 'Approved';
      }
      tr.append(el('td', w.id, 'mono'), el('td', w.ruleCode), el('td', w.compensatingControl), el('td', w.status), act);
      wvrBody.appendChild(tr);
    }
  }

  async function loadVaultAndAudit() {
    const vData = await api('GET', '/api/vault');
    const vBody = document.getElementById('vaultTableBody');
    vBody.replaceChildren();
    for (const d of vData.documents || []) {
      const tr = document.createElement('tr');
      const act = document.createElement('td');
      const decBtn = el('button', 'Decrypt', 'secondary');
      decBtn.addEventListener('click', async () => {
        try {
          const dec = await api('POST', `/api/vault/${encodeURIComponent(d.id)}/decrypt`, {});
          showBanner(`Decrypted ${d.id}: ${String(dec.content).slice(0, 120)}`);
        } catch (err) {
          showBanner(err.message, 'error');
        }
      });
      const holdBtn = el('button', d.legalHold ? 'Release Hold' : 'OCR Hold', 'secondary');
      holdBtn.addEventListener('click', async () => {
        try {
          await api('POST', `/api/vault/${encodeURIComponent(d.id)}/hold`, { legalHold: !d.legalHold });
          showBanner(`Updated legal hold on ${d.id}`);
          await refreshAll();
        } catch (err) {
          showBanner(err.message, 'error');
        }
      });
      act.append(decBtn, ' ', holdBtn);
      tr.append(
        el('td', d.id, 'mono'),
        el('td', d.title),
        el('td', d.docType),
        el('td', String(d.retainUntil || '').slice(0, 10)),
        el('td', d.legalHold ? 'ACTIVE' : 'NO'),
        el('td', d.status),
        act
      );
      vBody.appendChild(tr);
    }

    try {
      const invData = await api('GET', '/api/portal/invites');
      const invBody = document.getElementById('invitesTableBody');
      invBody.replaceChildren();
      for (const inv of invData.invites || []) {
        const tr = document.createElement('tr');
        const act = document.createElement('td');
        if (inv.status === 'ACTIVE') {
          const btn = el('button', 'Revoke', 'danger');
          btn.addEventListener('click', async () => {
            try {
              await api('POST', `/api/portal/invites/${encodeURIComponent(inv.id)}/revoke`, {});
              showBanner(`Revoked portal invite ${inv.id}`);
              await refreshAll();
            } catch (err) {
              showBanner(err.message, 'error');
            }
          });
          act.appendChild(btn);
        } else {
          act.textContent = 'Revoked';
        }
        tr.append(el('td', inv.id, 'mono'), el('td', inv.entityId), el('td', inv.assessorName), el('td', inv.assessorRole), el('td', inv.status), act);
        invBody.appendChild(tr);
      }
    } catch {
      const invBody = document.getElementById('invitesTableBody');
      invBody.replaceChildren();
      const emptyTr = document.createElement('tr');
      const emptyTd = el('td', 'Portal admin requires ADMIN / SECURITY_OFFICER / PRIVACY_OFFICER role.');
      emptyTd.colSpan = 6;
      emptyTr.appendChild(emptyTd);
      invBody.appendChild(emptyTr);
    }

    const aud = await api('GET', '/api/audit');
    document.getElementById('auditVerificationLine').textContent = `Audit Chain: ${aud.verification.valid ? 'VERIFIED' : 'BROKEN'} · Total Events: ${aud.verification.count} · Head Hash: ${aud.verification.headHash || 'N/A'}`;
    const audBody = document.getElementById('auditTableBody');
    audBody.replaceChildren();
    for (const e of (aud.entries || []).slice(-25).reverse()) {
      const tr = document.createElement('tr');
      tr.append(
        el('td', e.seq),
        el('td', String(e.timestamp).slice(0, 19)),
        el('td', e.action),
        el('td', `${e.actorId} (${e.actorRole})`),
        el('td', e.entityScope),
        el('td', String(e.hash).slice(0, 16), 'mono')
      );
      audBody.appendChild(tr);
    }
  }

  async function refreshAll() {
    try {
      await loadOverview();
      await loadEntitiesAndControls();
      await loadRisks();
      await loadBaas();
      await loadBreaches();
      await loadOps();
      await loadVaultAndAudit();
    } catch (err) {
      showBanner(err.message, 'error');
    }
  }

  function connectSse() {
    if (sse) sse.close();
    sse = new EventSource(`/api/events?apiKey=${encodeURIComponent(getApiKey())}`);
    sse.addEventListener('connected', () => {});
  }

  // Navigation
  for (const btn of document.querySelectorAll('.nav-btn')) {
    btn.addEventListener('click', () => {
      for (const b of document.querySelectorAll('.nav-btn')) b.classList.remove('active');
      for (const p of document.querySelectorAll('.view-panel')) p.classList.remove('active');
      btn.classList.add('active');
      document.getElementById(btn.getAttribute('data-view')).classList.add('active');
    });
  }

  apiKeySelect.addEventListener('change', () => {
    connectSse();
    refreshAll();
  });
  document.getElementById('refreshAllBtn').addEventListener('click', refreshAll);
  document.getElementById('controlEntitySelect').addEventListener('change', loadEntitiesAndControls);

  document.getElementById('runRadarBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/radar/run', { force: true });
      showBanner(`Posture Radar completed: ${res.passCount}/${res.entitiesEvaluated} passing (HPPR1)`);
      await refreshAll();
    } catch (err) {
      showBanner(err.message, 'error');
    }
  });

  document.getElementById('toggleFreezeBtn').addEventListener('click', async () => {
    try {
      await api('POST', '/api/governance/freeze', {
        active: !currentFreezeActive,
        reason: 'HHS OCR Investigation Freeze toggled from Studio',
      });
      showBanner(currentFreezeActive ? 'HHS OCR Freeze released' : 'HHS OCR Freeze activated');
      await refreshAll();
    } catch (err) {
      showBanner(err.message, 'error');
    }
  });

  document.getElementById('exportDossierBtn').addEventListener('click', () => {
    window.open(`/api/exports/ocr-dossier.html?apiKey=${encodeURIComponent(getApiKey())}`, '_blank');
  });
  document.getElementById('exportRisksCsvBtn').addEventListener('click', () => {
    window.open(`/api/exports/risks.csv?apiKey=${encodeURIComponent(getApiKey())}`, '_blank');
  });
  document.getElementById('exportBaasCsvBtn').addEventListener('click', () => {
    window.open(`/api/exports/baas.csv?apiKey=${encodeURIComponent(getApiKey())}`, '_blank');
  });
  document.getElementById('exportBreachesCsvBtn').addEventListener('click', () => {
    window.open(`/api/exports/breaches.csv?apiKey=${encodeURIComponent(getApiKey())}`, '_blank');
  });
  document.getElementById('exportAuditCsvBtn').addEventListener('click', () => {
    window.open(`/api/exports/audit.csv?apiKey=${encodeURIComponent(getApiKey())}`, '_blank');
  });

  document.getElementById('registerEntityForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const ent = await api('POST', '/api/entities', {
        name: document.getElementById('entName').value,
        entityType: document.getElementById('entType').value,
        entityScope: document.getElementById('entScope').value,
        ein: document.getElementById('entEin').value,
        npi: document.getElementById('entNpi').value || undefined,
        securityOfficer: document.getElementById('entSecOff').value,
      });
      showBanner(`Registered HIPAA entity ${ent.id}`);
      await refreshAll();
    } catch (err) {
      showBanner(err.message, 'error');
    }
  });

  document.getElementById('certifySraBtn').addEventListener('click', async () => {
    const id = document.getElementById('controlEntitySelect').value;
    try {
      await api('POST', `/api/entities/${encodeURIComponent(id)}/certify-sra`, {});
      showBanner(`Certified Annual SRA (HPRA1) for ${id}`);
      await refreshAll();
    } catch (err) {
      showBanner(err.message, 'error');
    }
  });

  document.getElementById('downloadOcrJsonBtn').addEventListener('click', () => {
    const id = document.getElementById('controlEntitySelect').value;
    window.open(`/api/entities/${encodeURIComponent(id)}/ocr-protocol?apiKey=${encodeURIComponent(getApiKey())}`, '_blank');
  });

  document.getElementById('createRiskForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const r = await api('POST', '/api/risks', {
        entityId: document.getElementById('riskEntityId').value,
        controlId: document.getElementById('riskControlId').value,
        assetName: document.getElementById('riskAssetName').value,
        title: document.getElementById('riskTitle').value,
        likelihood: Number(document.getElementById('riskLikelihood').value),
        impact: Number(document.getElementById('riskImpact').value),
        remediationBudgetCents: document.getElementById('riskBudgetCents').value,
      });
      showBanner(`Logged SRA Risk ${r.id} (${r.severity})`);
      await refreshAll();
    } catch (err) {
      showBanner(err.message, 'error');
    }
  });

  document.getElementById('createBaaForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const b = await api('POST', '/api/baas', {
        entityId: document.getElementById('baaEntityId').value,
        counterpartyName: document.getElementById('baaCounterparty').value,
        counterpartyEin: document.getElementById('baaEin').value,
        relationshipRole: document.getElementById('baaRole').value,
        breachNoticeHours: Number(document.getElementById('baaNoticeHours').value),
        subcontractorFlowDownRequired: true,
        clauses: [
          'PERMITTED_USES',
          'SAFEGUARDS_45_CFR_164',
          'BREACH_REPORTING_SLA',
          'SUBCONTRACTOR_FLOWDOWN',
          'PHI_ACCESS_AMENDMENT_ACCOUNTING',
          'HHS_BOOKS_ACCESS',
          'TERMINATION_RETURN_DESTROY',
          'NPRM_24H_CONTINGENCY_NOTICE',
        ],
      });
      showBanner(`Drafted BAA ${b.id}`);
      await refreshAll();
    } catch (err) {
      showBanner(err.message, 'error');
    }
  });

  document.getElementById('createBreachForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const b = await api('POST', '/api/breaches', {
        entityId: document.getElementById('breachEntityId').value,
        incidentTitle: document.getElementById('breachTitle').value,
        individualsAffected: Number(document.getElementById('breachIndividuals').value),
        encryptedNistSafeHarbor: document.getElementById('breachEncrypted').value === 'true',
        natureAndExtentOfPhi: document.getElementById('breachNature').value,
        unauthorizedPerson: document.getElementById('breachActor').value,
        actuallyAcquiredOrViewed: document.getElementById('breachAcquired').value,
        mitigationExtent: document.getElementById('breachMitigation').value,
      });
      showBanner(`Logged breach ${b.id}: ${b.determination}`);
      await refreshAll();
    } catch (err) {
      showBanner(err.message, 'error');
    }
  });

  document.getElementById('createAccessForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const a = await api('POST', '/api/access-reviews', {
        entityId: document.getElementById('accessEntityId').value,
        reviewPeriod: document.getElementById('accessPeriod').value,
        totalEphiUsers: Number(document.getElementById('accessUsers').value),
        excessPrivilegeCount: Number(document.getElementById('accessExcess').value),
        terminatedCount: Number(document.getElementById('accessTerm').value),
        terminatedWithin24hCount: Number(document.getElementById('accessTerm24h').value),
        mfaEnforcedPct: 100,
      });
      showBanner(`Recorded Access Review ${a.id}`);
      await refreshAll();
    } catch (err) {
      showBanner(err.message, 'error');
    }
  });

  document.getElementById('createDrillForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const d = await api('POST', '/api/restore-drills', {
        entityId: document.getElementById('drillEntityId').value,
        systemName: document.getElementById('drillSystem').value,
        actualRtoHours: Number(document.getElementById('drillRto').value),
        backupSnapshotId: document.getElementById('drillSnapshot').value,
        immutableBackupVerified: true,
        checksumIntegrityVerified: true,
      });
      showBanner(`Recorded Restore Drill ${d.id}`);
      await refreshAll();
    } catch (err) {
      showBanner(err.message, 'error');
    }
  });

  document.getElementById('createWaiverForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const w = await api('POST', '/api/waivers', {
        entityId: document.getElementById('waiverEntityId').value,
        ruleCode: document.getElementById('waiverRuleCode').value,
        compensatingControl: document.getElementById('waiverCompControl').value,
      });
      showBanner(`Requested Waiver ${w.id}`);
      await refreshAll();
    } catch (err) {
      showBanner(err.message, 'error');
    }
  });

  document.getElementById('storeVaultForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const d = await api('POST', '/api/vault', {
        entityId: document.getElementById('vaultEntityId').value,
        docType: document.getElementById('vaultDocType').value,
        title: document.getElementById('vaultTitle').value,
        content: document.getElementById('vaultContent').value,
      });
      showBanner(`Encrypted artifact ${d.id} into 6-year vault`);
      await refreshAll();
    } catch (err) {
      showBanner(err.message, 'error');
    }
  });

  document.getElementById('rotateKekBtn').addEventListener('click', async () => {
    try {
      const r = await api('POST', '/api/vault/rotate-kek', {});
      showBanner(`Rotated Vault KEK to v${r.kekVersion}`);
      await refreshAll();
    } catch (err) {
      showBanner(err.message, 'error');
    }
  });

  document.getElementById('rotateEd25519Btn').addEventListener('click', async () => {
    try {
      const r = await api('POST', '/api/keys/rotate', {});
      showBanner(`Rotated Ed25519 signing key to ${r.activeKid}`);
      await refreshAll();
    } catch (err) {
      showBanner(err.message, 'error');
    }
  });

  document.getElementById('createInviteForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const inv = await api('POST', '/api/portal/invites', {
        entityId: document.getElementById('inviteEntityId').value,
        assessorName: document.getElementById('inviteName').value,
        assessorRole: document.getElementById('inviteRole').value,
        pin: document.getElementById('invitePin').value,
      });
      showBanner(`Created Portal Invite ${inv.id}`);
      await refreshAll();
    } catch (err) {
      showBanner(err.message, 'error');
    }
  });

  document.getElementById('createWebhookForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const ep = await api('POST', '/api/webhooks', {
        name: document.getElementById('whName').value,
        url: document.getElementById('whUrl').value,
      });
      showBanner(`Registered Webhook ${ep.id}`);
      await refreshAll();
    } catch (err) {
      showBanner(err.message, 'error');
    }
  });

  connectSse();
  refreshAll();
})();
