'use strict';

(function initCmmcStudio() {
  let apiKey = 'cmmc_adm_demo_001';
  let activeView = 'overview';
  let catalogCache = null;
  let enclavesCache = [];

  const roleSelect = document.getElementById('roleSelect');
  const statusBanner = document.getElementById('statusBanner');
  const viewHeading = document.getElementById('viewHeading');
  const navList = document.getElementById('navList');

  const VIEW_TITLES = {
    overview: '1. Overview & SPRS Posture Radar',
    enclaves: '2. CUI Enclaves & OSCAL 1.1.2 SSP',
    controls: '3. 110-Control NIST SP 800-171 SPRS Matrix',
    poams: '4. 180-Day Statutory POA&M Studio',
    incidents: '5. DFARS 252.204-7012 Incidents & Subcontractors',
    vault: '6. 7-Year CUI Evidence Vault & C3PAO Portal',
    governance: '7. Governance, Webhooks & Audit Chain',
  };

  function setStatus(msg, isDanger) {
    statusBanner.textContent = msg;
    statusBanner.className = isDanger ? 'status-banner danger' : 'status-banner';
  }

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function makeBadge(text, variant) {
    const span = document.createElement('span');
    span.className = variant ? `badge ${variant}` : 'badge';
    span.textContent = String(text);
    return span;
  }

  function makeButton(label, cls, onClick) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = cls || 'btn secondary';
    btn.textContent = label;
    btn.addEventListener('click', onClick);
    return btn;
  }

  async function api(method, routePath, body) {
    const opts = {
      method,
      headers: { 'X-API-Key': apiKey },
    };
    if (body !== undefined) {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(routePath, opts);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(data.error || `HTTP ${res.status}`);
      err.code = data.code;
      throw err;
    }
    return data;
  }

  function populateEnclaveSelects(enclaves) {
    const ids = ['ctrlEnclaveSelect', 'poamEnclave', 'incEnclave', 'subEnclave', 'vltEnclave', 'pinvEnclave', 'wavEnclave'];
    for (const id of ids) {
      const sel = document.getElementById(id);
      if (!sel) continue;
      const prev = sel.value;
      clearNode(sel);
      for (const enc of enclaves) {
        const opt = document.createElement('option');
        opt.value = enc.id;
        opt.textContent = `${enc.name} (${enc.cageCode} / ${enc.contractBranch})`;
        sel.appendChild(opt);
      }
      if (prev && enclaves.some((e) => e.id === prev)) {
        sel.value = prev;
      }
    }
  }

  async function loadOverview() {
    const data = await api('GET', '/api/overview');
    enclavesCache = data.enclaves || [];
    populateEnclaveSelects(enclavesCache);

    if (data.dodAuditFreeze) {
      setStatus(`GLOBAL DOD / DIBCAC AUDIT FREEZE ACTIVE: ${data.freezeReason || 'All mutating actions locked'}`, true);
    } else {
      setStatus(
        `CMMCForge Operational | Avg SPRS: ${data.totals.avgSprsScore}/110 | Passing Gates: ${data.totals.passingGates}/${data.totals.enclaves} | Open POA&Ms: ${data.totals.openPoams}`,
        false
      );
    }

    const kpiGrid = document.getElementById('kpiGrid');
    clearNode(kpiGrid);
    const cards = [
      ['CUI Enclaves', data.totals.enclaves],
      ['Passing Award Gate', `${data.totals.passingGates}/${data.totals.enclaves}`],
      ['Avg SPRS Score', `${data.totals.avgSprsScore} / 110`],
      ['Open 180d POA&Ms', data.totals.openPoams],
      ['DFARS 72h Incidents', data.totals.openDfarsIncidents],
      ['CUI Vault Artifacts', data.totals.vaultDocuments],
    ];
    for (const [label, value] of cards) {
      const card = document.createElement('div');
      card.className = 'kpi-card';
      const lEl = document.createElement('div');
      lEl.className = 'label';
      lEl.textContent = label;
      const vEl = document.createElement('div');
      vEl.className = 'value';
      vEl.textContent = String(value);
      card.appendChild(lEl);
      card.appendChild(vEl);
      kpiGrid.appendChild(card);
    }

    const gateBody = document.getElementById('overviewGateBody');
    clearNode(gateBody);
    for (const g of data.gates || []) {
      const tr = document.createElement('tr');
      const cols = [
        g.enclaveName,
        `${g.cageCode} / ${g.samUei}`,
        g.contractBranch,
        g.targetLevel,
        `${g.sprsScore} (${g.metCount}/${g.totalControls})`,
      ];
      for (const c of cols) {
        const td = document.createElement('td');
        td.textContent = String(c);
        tr.appendChild(td);
      }
      const stTd = document.createElement('td');
      stTd.appendChild(makeBadge(g.certificationStatus, g.certificationStatus === 'FINAL_CERTIFIED' ? 'ok' : 'warn'));
      tr.appendChild(stTd);

      const gateTd = document.createElement('td');
      gateTd.appendChild(makeBadge(g.decision, g.decision === 'PASS' ? 'ok' : 'danger'));
      tr.appendChild(gateTd);

      const blkTd = document.createElement('td');
      blkTd.textContent = (g.blockers || []).length > 0 ? g.blockers.join(', ') : 'None';
      tr.appendChild(blkTd);
      gateBody.appendChild(tr);
    }
  }

  async function loadEnclaves() {
    const data = await api('GET', '/api/enclaves');
    enclavesCache = data.enclaves || [];
    populateEnclaveSelects(enclavesCache);
    const tbody = document.getElementById('enclavesTableBody');
    clearNode(tbody);
    for (const enc of enclavesCache) {
      const tr = document.createElement('tr');
      const cells = [
        enc.name,
        `${enc.cageCode} / ${enc.samUei}`,
        enc.contractBranch,
        enc.status,
        `${enc.score.sprsScore} (${enc.score.metCount}/110)`,
      ];
      for (const val of cells) {
        const td = document.createElement('td');
        td.textContent = String(val);
        tr.appendChild(td);
      }
      const actTd = document.createElement('td');
      const wrap = document.createElement('div');
      wrap.className = 'actions-row';
      if (enc.status !== 'CERTIFIED') {
        wrap.appendChild(
          makeButton('Certify SSP', 'btn', async () => {
            try {
              await api('POST', `/api/enclaves/${enc.id}/certify`, { notes: 'Certified via Command Studio' });
              setStatus(`Certified SSP for ${enc.name} (CMSP1 issued)`, false);
              await refreshCurrentView();
            } catch (err) {
              setStatus(err.message, true);
            }
          })
        );
      }
      wrap.appendChild(
        makeButton('OSCAL SSP', 'btn secondary', async () => {
          try {
            const oscal = await api('GET', `/api/enclaves/${enc.id}/oscal-ssp`);
            document.getElementById('oscalOutput').textContent = JSON.stringify(oscal, null, 2);
            setStatus(`Compiled NIST OSCAL 1.1.2 SSP for ${enc.cageCode}`, false);
          } catch (err) {
            setStatus(err.message, true);
          }
        })
      );
      actTd.appendChild(wrap);
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    }
  }

  async function loadControlsView() {
    if (!catalogCache) {
      catalogCache = await api('GET', '/api/catalog');
      const famSel = document.getElementById('ctrlFamilyFilter');
      for (const [code, name] of Object.entries(catalogCache.families || {})) {
        const opt = document.createElement('option');
        opt.value = code;
        opt.textContent = `${code} — ${name}`;
        famSel.appendChild(opt);
      }
    }
    const encId = document.getElementById('ctrlEnclaveSelect').value || (enclavesCache[0] && enclavesCache[0].id);
    if (!encId) return;
    const famFilter = document.getElementById('ctrlFamilyFilter').value || 'ALL';
    const data = await api('GET', `/api/enclaves/${encId}/controls`);
    const summaryEl = document.getElementById('ctrlScoreSummary');
    summaryEl.textContent = `SPRS Score: ${data.score.sprsScore} / 110 (Range -203..+110) | MET: ${data.score.metCount}/110 (${data.score.compliancePct}) | Status: ${data.score.certificationStatus}`;

    const tbody = document.getElementById('controlsTableBody');
    clearNode(tbody);
    const filtered = (data.controls || []).filter((c) => famFilter === 'ALL' || c.family === famFilter);
    for (const ctrl of filtered) {
      const tr = document.createElement('tr');
      const cols = [ctrl.cmmcId, ctrl.family, ctrl.weight, ctrl.poamEligible ? 'Yes' : 'No (Locked)', ctrl.title];
      for (const val of cols) {
        const td = document.createElement('td');
        td.textContent = String(val);
        tr.appendChild(td);
      }
      const stTd = document.createElement('td');
      stTd.appendChild(makeBadge(ctrl.status, ctrl.status === 'MET' ? 'ok' : ctrl.status === 'PARTIAL' ? 'warn' : 'danger'));
      tr.appendChild(stTd);

      const actTd = document.createElement('td');
      const nextStatus = ctrl.status === 'MET' ? 'NOT_MET' : 'MET';
      actTd.appendChild(
        makeButton(`Set ${nextStatus}`, 'btn secondary', async () => {
          try {
            await api('POST', `/api/enclaves/${encId}/controls`, {
              updates: [{ controlId: ctrl.cmmcId, status: nextStatus }],
            });
            setStatus(`Updated ${ctrl.cmmcId} -> ${nextStatus}`, false);
            await loadControlsView();
          } catch (err) {
            setStatus(err.message, true);
          }
        })
      );
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    }

    const asmData = await api('GET', '/api/assessments');
    const asmBody = document.getElementById('assessmentsTableBody');
    clearNode(asmBody);
    for (const asm of asmData.assessments || []) {
      const tr = document.createElement('tr');
      const cols = [asm.id, asm.enclaveId, asm.sprsScore, `${asm.metCount}/110`, asm.status];
      for (const v of cols) {
        const td = document.createElement('td');
        td.textContent = String(v);
        tr.appendChild(td);
      }
      const actTd = document.createElement('td');
      if (asm.status !== 'AFFIRMED') {
        actTd.appendChild(
          makeButton('Affirm (CMSR1)', 'btn', async () => {
            try {
              await api('POST', `/api/assessments/${asm.id}/affirm`, { notes: '32 CFR 170.22 Affirmation' });
              setStatus(`Affirmed SPRS assessment ${asm.id}`, false);
              await loadControlsView();
            } catch (err) {
              setStatus(err.message, true);
            }
          })
        );
      } else {
        actTd.textContent = 'Affirmed';
      }
      tr.appendChild(actTd);
      asmBody.appendChild(tr);
    }
  }

  async function loadPoams() {
    const data = await api('GET', '/api/poams');
    const tbody = document.getElementById('poamsTableBody');
    clearNode(tbody);
    for (const p of data.poams || []) {
      const tr = document.createElement('tr');
      const cols = [p.id, p.enclaveId, `${p.controlId} (wt ${p.controlWeight})`, p.status, p.dueDate.slice(0, 10), p.estimatedCostCents];
      for (const v of cols) {
        const td = document.createElement('td');
        td.textContent = String(v);
        tr.appendChild(td);
      }
      const actTd = document.createElement('td');
      if (p.status !== 'CLOSED') {
        actTd.appendChild(
          makeButton('Close POA&M', 'btn', async () => {
            try {
              await api('POST', `/api/poams/${p.id}/close`, {
                evidenceVaultDocId: 'vlt_studio_verified',
                notes: 'Verified closure in Studio',
              });
              setStatus(`Closed POA&M ${p.id} and updated SPRS score`, false);
              await loadPoams();
            } catch (err) {
              setStatus(err.message, true);
            }
          })
        );
      } else {
        actTd.textContent = 'Closed (CMPO1)';
      }
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    }
  }

  async function loadIncidentsAndSubs() {
    const [incData, subData] = await Promise.all([
      api('GET', '/api/incidents'),
      api('GET', '/api/subcontractors'),
    ]);

    const incBody = document.getElementById('incidentsTableBody');
    clearNode(incBody);
    for (const inc of incData.incidents || []) {
      const tr = document.createElement('tr');
      const cols = [
        inc.id,
        inc.contractNumber,
        inc.status,
        inc.sla && inc.sla.overdue72h ? 'OVERDUE' : 'ON-TIME',
        inc.dibnetCaseNumber || 'PENDING',
      ];
      for (const v of cols) {
        const td = document.createElement('td');
        td.textContent = String(v);
        tr.appendChild(td);
      }
      const actTd = document.createElement('td');
      if (inc.status !== 'CLOSED') {
        actTd.appendChild(
          makeButton('Submit DIBNet & Close', 'btn', async () => {
            try {
              await api('POST', `/api/incidents/${inc.id}/close`, {
                dibnetCaseNumber: `DIBNET-2026-${Math.floor(1000 + Math.random() * 8999)}`,
                mediumAssuranceCertVerified: true,
                forensicImagesPreserved: true,
              });
              setStatus(`Closed DFARS incident ${inc.id} (CMIN1 issued)`, false);
              await loadIncidentsAndSubs();
            } catch (err) {
              setStatus(err.message, true);
            }
          })
        );
      } else {
        actTd.textContent = 'Closed (CMIN1)';
      }
      tr.appendChild(actTd);
      incBody.appendChild(tr);
    }

    const subBody = document.getElementById('subsTableBody');
    clearNode(subBody);
    for (const sub of subData.subcontractors || []) {
      const tr = document.createElement('tr');
      const cols = [sub.name, `${sub.cageCode} / ${sub.samUei}`, sub.certifiedLevel, sub.sprsScore, sub.status];
      for (const v of cols) {
        const td = document.createElement('td');
        td.textContent = String(v);
        tr.appendChild(td);
      }
      const actTd = document.createElement('td');
      if (sub.status !== 'VERIFIED') {
        actTd.appendChild(
          makeButton('Verify Flow-Down', 'btn', async () => {
            try {
              await api('POST', `/api/subcontractors/${sub.id}/verify`, { notes: 'Verified DFARS 252.204-7021' });
              setStatus(`Verified subcontractor ${sub.cageCode} (CMSC1 issued)`, false);
              await loadIncidentsAndSubs();
            } catch (err) {
              setStatus(err.message, true);
            }
          })
        );
      } else {
        actTd.textContent = 'Verified (CMSC1)';
      }
      tr.appendChild(actTd);
      subBody.appendChild(tr);
    }
  }

  async function loadVaultAndPortal() {
    const vltData = await api('GET', '/api/vault');
    const vltBody = document.getElementById('vaultTableBody');
    clearNode(vltBody);
    for (const doc of vltData.documents || []) {
      const tr = document.createElement('tr');
      const cols = [doc.id, doc.enclaveId, doc.cuiMarking, doc.title, doc.status, doc.legalHold ? 'LOCKED' : 'None'];
      for (const v of cols) {
        const td = document.createElement('td');
        td.textContent = String(v);
        tr.appendChild(td);
      }
      vltBody.appendChild(tr);
    }

    try {
      const pData = await api('GET', '/api/portal-invites');
      const pBody = document.getElementById('portalInvitesBody');
      clearNode(pBody);
      for (const inv of pData.invites || []) {
        const tr = document.createElement('tr');
        const cols = [inv.id, inv.enclaveId, inv.assessorRole, inv.recipientOrg, inv.status];
        for (const v of cols) {
          const td = document.createElement('td');
          td.textContent = String(v);
          tr.appendChild(td);
        }
        const actTd = document.createElement('td');
        if (inv.status === 'ACTIVE') {
          actTd.appendChild(
            makeButton('Revoke', 'btn danger', async () => {
              try {
                await api('POST', `/api/portal-invites/${inv.id}/revoke`, {});
                setStatus(`Revoked portal invite ${inv.id}`, false);
                await loadVaultAndPortal();
              } catch (err) {
                setStatus(err.message, true);
              }
            })
          );
        } else {
          actTd.textContent = 'Revoked';
        }
        tr.appendChild(actTd);
        pBody.appendChild(tr);
      }
    } catch {
      // Role without portal:admin permission
    }
  }

  async function loadGovernance() {
    const [wavData, audData] = await Promise.all([
      api('GET', '/api/waivers'),
      api('GET', '/api/audit'),
    ]);

    const wavBody = document.getElementById('waiversTableBody');
    clearNode(wavBody);
    for (const w of wavData.waivers || []) {
      const tr = document.createElement('tr');
      const cols = [w.id, w.enclaveId, w.ruleCode, w.status, w.expiresAt.slice(0, 10)];
      for (const v of cols) {
        const td = document.createElement('td');
        td.textContent = String(v);
        tr.appendChild(td);
      }
      const actTd = document.createElement('td');
      if (w.status === 'PENDING_APPROVAL') {
        actTd.appendChild(
          makeButton('Approve (CMWA1)', 'btn', async () => {
            try {
              await api('POST', `/api/waivers/${w.id}/approve`, { notes: 'Approved in Studio' });
              setStatus(`Approved waiver ${w.id}`, false);
              await loadGovernance();
            } catch (err) {
              setStatus(err.message, true);
            }
          })
        );
      } else {
        actTd.textContent = w.status;
      }
      tr.appendChild(actTd);
      wavBody.appendChild(tr);
    }

    try {
      const whData = await api('GET', '/api/webhooks');
      const whBody = document.getElementById('webhooksTableBody');
      clearNode(whBody);
      for (const wh of whData.webhooks || []) {
        const tr = document.createElement('tr');
        for (const v of [wh.id, wh.name, wh.url, wh.active ? 'ACTIVE' : 'PAUSED']) {
          const td = document.createElement('td');
          td.textContent = String(v);
          tr.appendChild(td);
        }
        whBody.appendChild(tr);
      }
    } catch {
      // Role without webhooks:read
    }

    const chainEl = document.getElementById('auditChainStatus');
    chainEl.textContent = `Audit Chain Integrity: ${audData.chain.valid ? 'VERIFIED VALID' : 'TAMPERED'} (${audData.chain.count} entries)`;
    chainEl.className = audData.chain.valid ? 'status-banner' : 'status-banner danger';

    const audBody = document.getElementById('auditTableBody');
    clearNode(audBody);
    const recent = (audData.entries || []).slice(-25).reverse();
    for (const e of recent) {
      const tr = document.createElement('tr');
      for (const v of [e.seq, e.timestamp, e.action, e.actorId, e.actorRole, String(e.hash).slice(0, 16)]) {
        const td = document.createElement('td');
        td.textContent = String(v);
        tr.appendChild(td);
      }
      audBody.appendChild(tr);
    }
  }

  async function refreshCurrentView() {
    try {
      if (activeView === 'overview') await loadOverview();
      else if (activeView === 'enclaves') await loadEnclaves();
      else if (activeView === 'controls') await loadControlsView();
      else if (activeView === 'poams') await loadPoams();
      else if (activeView === 'incidents') await loadIncidentsAndSubs();
      else if (activeView === 'vault') await loadVaultAndPortal();
      else if (activeView === 'governance') await loadGovernance();
    } catch (err) {
      setStatus(err.message, true);
    }
  }

  navList.addEventListener('click', async (ev) => {
    const btn = ev.target.closest('button[data-view]');
    if (!btn) return;
    activeView = btn.getAttribute('data-view');
    for (const b of navList.querySelectorAll('button[data-view]')) {
      b.className = b === btn ? 'nav-btn active' : 'nav-btn';
    }
    for (const sec of document.querySelectorAll('.view-section')) {
      sec.className = sec.id === `view-${activeView}` ? 'view-section active' : 'view-section';
    }
    viewHeading.textContent = VIEW_TITLES[activeView] || activeView;
    await refreshCurrentView();
  });

  roleSelect.addEventListener('change', async () => {
    apiKey = roleSelect.value;
    await loadOverview();
    await refreshCurrentView();
  });

  document.getElementById('btnRefreshAll').addEventListener('click', refreshCurrentView);

  document.getElementById('btnRunRadar').addEventListener('click', async () => {
    try {
      const snap = await api('POST', '/api/radar/run', { force: true });
      setStatus(`Posture Radar ${snap.id} complete — Avg SPRS ${snap.avgSprsScore}/110 (${snap.passingCount}/${snap.enclaveCount} PASS)`, false);
      await loadOverview();
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  for (const btn of document.querySelectorAll('button[data-export]')) {
    btn.addEventListener('click', () => {
      const kind = btn.getAttribute('data-export');
      window.open(`/api/exports/${kind}.csv?apiKey=${encodeURIComponent(apiKey)}`, '_blank');
    });
  }

  document.getElementById('btnOpenDossier').addEventListener('click', () => {
    window.open(`/api/exports/dossier.html?apiKey=${encodeURIComponent(apiKey)}`, '_blank');
  });

  document.getElementById('formRegisterEnclave').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const created = await api('POST', '/api/enclaves', {
        name: document.getElementById('encName').value.trim(),
        cageCode: document.getElementById('encCage').value.trim(),
        samUei: document.getElementById('encUei').value.trim(),
        contractBranch: document.getElementById('encBranch').value,
        targetLevel: document.getElementById('encLevel').value,
        sspVersion: document.getElementById('encSspVer').value.trim(),
        usesExternalCsp: true,
        fedrampModerateEquivalent: true,
        fips140ValidatedCrypto: true,
      });
      setStatus(`Registered CUI Enclave ${created.id} (${created.cageCode})`, false);
      await loadEnclaves();
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById('ctrlEnclaveSelect').addEventListener('change', loadControlsView);
  document.getElementById('ctrlFamilyFilter').addEventListener('change', loadControlsView);

  document.getElementById('btnRecordAssessment').addEventListener('click', async () => {
    try {
      const enclaveId = document.getElementById('ctrlEnclaveSelect').value;
      const asm = await api('POST', '/api/assessments', { enclaveId, assessorOrg: 'Command Studio ISSM' });
      setStatus(`Recorded SPRS Assessment ${asm.id} (Score ${asm.sprsScore})`, false);
      await loadControlsView();
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById('formCreatePoam').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const poam = await api('POST', '/api/poams', {
        enclaveId: document.getElementById('poamEnclave').value,
        controlId: document.getElementById('poamControl').value.trim(),
        estimatedCostCents: document.getElementById('poamCost').value.trim(),
        weaknessDescription: document.getElementById('poamWeakness').value.trim(),
        remediationPlan: document.getElementById('poamPlan').value.trim(),
      });
      setStatus(`Created 180-Day POA&M ${poam.id}`, false);
      await loadPoams();
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById('formReportIncident').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const inc = await api('POST', '/api/incidents', {
        enclaveId: document.getElementById('incEnclave').value,
        contractNumber: document.getElementById('incContract').value.trim(),
        summary: document.getElementById('incSummary').value.trim(),
      });
      setStatus(`Logged DFARS 72h Incident ${inc.id}`, false);
      await loadIncidentsAndSubs();
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById('formRegisterSub').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const sub = await api('POST', '/api/subcontractors', {
        enclaveId: document.getElementById('subEnclave').value,
        name: document.getElementById('subName').value.trim(),
        cageCode: document.getElementById('subCage').value.trim(),
        samUei: document.getElementById('subUei').value.trim(),
        sprsScore: Number(document.getElementById('subSprs').value),
        dfars7012FlowdownAccepted: true,
        dfars7021FlowdownAccepted: true,
      });
      setStatus(`Registered subcontractor ${sub.cageCode}`, false);
      await loadIncidentsAndSubs();
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById('formVaultUpload').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const doc = await api('POST', '/api/vault', {
        enclaveId: document.getElementById('vltEnclave').value,
        docType: document.getElementById('vltDocType').value.trim(),
        title: document.getElementById('vltTitle').value.trim(),
        content: document.getElementById('vltContent').value.trim(),
      });
      setStatus(`Encrypted & stored CUI artifact ${doc.id}`, false);
      await loadVaultAndPortal();
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById('btnRotateKek').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/vault/rotate-kek', {});
      setStatus(`Rotated Vault KEK to v${res.kekVersion} (re-wrapped ${res.rewrappedDeks} enclave DEKs)`, false);
      await loadVaultAndPortal();
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById('formPortalInvite').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const inv = await api('POST', '/api/portal-invites', {
        enclaveId: document.getElementById('pinvEnclave').value,
        assessorRole: document.getElementById('pinvRole').value,
        recipientOrg: document.getElementById('pinvOrg').value.trim(),
        pin: document.getElementById('pinvPin').value.trim(),
      });
      setStatus(`Created external portal invite ${inv.id}`, false);
      await loadVaultAndPortal();
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById('btnEnableFreeze').addEventListener('click', async () => {
    try {
      await api('POST', '/api/governance/freeze', { active: true, reason: 'DIBCAC Live Audit Window' });
      await loadOverview();
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById('btnReleaseFreeze').addEventListener('click', async () => {
    try {
      await api('POST', '/api/governance/freeze', { active: false });
      await loadOverview();
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById('btnRotateKeys').addEventListener('click', async () => {
    try {
      const rot = await api('POST', '/api/keys/rotate', {});
      setStatus(`Rotated Ed25519 JWKS signing key to ${rot.activeKid}`, false);
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById('formRequestWaiver').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const wav = await api('POST', '/api/waivers', {
        enclaveId: document.getElementById('wavEnclave').value,
        ruleCode: document.getElementById('wavRule').value,
        justification: document.getElementById('wavJust').value.trim(),
      });
      setStatus(`Requested waiver ${wav.id}`, false);
      await loadGovernance();
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById('formRegisterWebhook').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const wh = await api('POST', '/api/webhooks', {
        name: document.getElementById('whName').value.trim(),
        url: document.getElementById('whUrl').value.trim(),
      });
      setStatus(`Registered webhook ${wh.id}`, false);
      await loadGovernance();
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  loadOverview().catch((err) => setStatus(err.message, true));
})();
