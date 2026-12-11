'use strict';

(() => {
  let activeApiKey = 'avsec_admin_demo_key_109';
  let currentPrograms = [];
  let globalFrozen = false;

  const qs = (sel) => document.querySelector(sel);
  const qsa = (sel) => Array.from(document.querySelectorAll(sel));

  function showToast(msg) {
    const el = qs('#toast');
    if (!el) return;
    el.textContent = msg;
    el.classList.add('visible');
    window.setTimeout(() => el.classList.remove('visible'), 3600);
  }

  function clearEl(el) {
    if (!el) return;
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function createEl(tag, text, className) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function badgeFor(status) {
    const s = String(status || '').toUpperCase();
    let cls = 'badge warn';
    if (s === 'PASS' || s === 'APPROVED' || s === 'RELEASED' || s === 'CERTIFIED' || s === 'CLOSED' || s === 'ACTIVE') {
      cls = 'badge pass';
    } else if (s === 'BLOCKED' || s === 'FROZEN' || s === 'FAIL' || s === 'FAILED_CHECKS' || s === 'UNACCEPTABLE' || s === 'BREACHED') {
      cls = 'badge blocked';
    }
    return createEl('span', s, cls);
  }

  function buildTable(headers, rowNodes) {
    const table = document.createElement('table');
    const thead = document.createElement('thead');
    const trHead = document.createElement('tr');
    headers.forEach((h) => trHead.appendChild(createEl('th', h)));
    thead.appendChild(trHead);
    table.appendChild(thead);

    const tbody = document.createElement('tbody');
    if (rowNodes.length === 0) {
      const tr = document.createElement('tr');
      const td = createEl('td', 'No records available');
      td.colSpan = headers.length;
      tr.appendChild(td);
      tbody.appendChild(tr);
    } else {
      rowNodes.forEach((tr) => tbody.appendChild(tr));
    }
    table.appendChild(tbody);
    return table;
  }

  async function api(method, path, body) {
    const headers = { 'X-API-Key': activeApiKey };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(path, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let data = null;
    try {
      data = JSON.parse(text);
    } catch {
      data = text;
    }
    if (!res.ok) {
      throw new Error((data && data.error) || `HTTP ${res.status}`);
    }
    return data;
  }

  function populateProgramSelects() {
    const ids = ['#sraProgramSelect', '#flsProgramSelect', '#occProgramSelect', '#vaultProgramSelect', '#inviteProgramSelect'];
    ids.forEach((sel) => {
      const selectEl = qs(sel);
      if (!selectEl) return;
      const prev = selectEl.value;
      clearEl(selectEl);
      currentPrograms.forEach((p) => {
        const opt = createEl('option', `${p.name} (${p.authority})`);
        opt.value = p.id;
        selectEl.appendChild(opt);
      });
      if (prev && currentPrograms.some((p) => p.id === prev)) {
        selectEl.value = prev;
      }
    });
  }

  async function loadOverview() {
    const data = await api('GET', '/api/overview');
    globalFrozen = Boolean(data.governance && data.governance.globalFreeze);
    const kpiGrid = qs('#kpiGrid');
    clearEl(kpiGrid);
    const items = [
      ['Aircraft Programs', data.kpis.programsTotal],
      ['Airworthiness PASS', data.kpis.programsPassing],
      ['Blocked / Frozen', `${data.kpis.programsBlocked} / ${data.kpis.programsFrozen}`],
      ['Open SAL-3 Threats', data.kpis.openSal3Threats],
      ['Released FLS Loads', data.kpis.releasedFlsLoads],
      ['Overdue 72h ECCAIRS2', data.kpis.overdue72hOccurrences],
      ['Fleet AOG Exposure', data.fleetAogExposure.combinedExposureUsd],
      ['Audit Chain Valid', data.auditIntegrity.valid ? 'VERIFIED' : 'BROKEN'],
    ];
    items.forEach(([label, value]) => {
      const card = createEl('div', null, 'card');
      card.appendChild(createEl('div', label, 'kpi-label'));
      card.appendChild(createEl('div', value, 'kpi-value'));
      kpiGrid.appendChild(card);
    });

    const wrap = qs('#gatesTableWrap');
    clearEl(wrap);
    const rows = (data.gates || []).map((g) => {
      const tr = document.createElement('tr');
      tr.appendChild(createEl('td', g.programName));
      tr.appendChild(createEl('td', g.authority));
      tr.appendChild(createEl('td', g.orgApprovalNumber));
      tr.appendChild(createEl('td', g.activeFlsPartNumber));
      const tdDec = document.createElement('td');
      tdDec.appendChild(badgeFor(g.decision));
      tr.appendChild(tdDec);
      tr.appendChild(createEl('td', `${g.readinessScore}%`));
      tr.appendChild(createEl('td', g.blockers.length > 0 ? g.blockers.join(' | ') : 'Cleared'));
      return tr;
    });
    wrap.appendChild(buildTable(['Program', 'Authority', 'Approval', 'Active FLS', 'Gate', 'Readiness', 'Blockers'], rows));
  }

  async function loadProgramsAndControls() {
    const [progRes, ctrlRes] = await Promise.all([api('GET', '/api/programs'), api('GET', '/api/controls')]);
    currentPrograms = progRes.programs || [];
    populateProgramSelects();

    const pWrap = qs('#programsListWrap');
    clearEl(pWrap);
    const pRows = currentPrograms.map((p) => {
      const tr = document.createElement('tr');
      tr.appendChild(createEl('td', p.name));
      tr.appendChild(createEl('td', p.orgApprovalNumber));
      tr.appendChild(createEl('td', p.referenceIcao24));
      tr.appendChild(createEl('td', p.activeFlsPartNumber));
      const tdCert = document.createElement('td');
      tdCert.appendChild(badgeFor(p.ismsCertified ? 'CERTIFIED' : 'BLOCKED'));
      tr.appendChild(tdCert);
      const tdAct = document.createElement('td');
      const btn = createEl('button', 'Certify ISMS (AVIS1)', 'btn secondary');
      btn.type = 'button';
      btn.addEventListener('click', async () => {
        const pin = window.prompt('Enter 2nd-factor e-Signature PIN for AVIS1 ISMS Certification:');
        if (!pin) return;
        try {
          await api('POST', `/api/programs/${encodeURIComponent(p.id)}/certify-isms`, {
            esigPin: pin,
            signatureMeaning: 'PART_IS_ISMM_CERTIFIED',
          });
          showToast(`Certified EASA Part-IS ISMS for ${p.name}`);
          await syncAll();
        } catch (err) {
          showToast(err.message);
        }
      });
      tdAct.appendChild(btn);
      tr.appendChild(tdAct);
      return tr;
    });
    pWrap.appendChild(buildTable(['Program', 'Approval', 'ICAO24', 'Active FLS', 'Part-IS ISMS', 'Action'], pRows));

    const cWrap = qs('#controlsListWrap');
    clearEl(cWrap);
    const cRows = (ctrlRes.controls || []).slice(0, 28).map((c) => {
      const tr = document.createElement('tr');
      tr.appendChild(createEl('td', c.programId));
      tr.appendChild(createEl('td', c.code));
      tr.appendChild(createEl('td', c.title));
      const tdSt = document.createElement('td');
      tdSt.appendChild(badgeFor(c.status));
      tr.appendChild(tdSt);
      const tdBtn = document.createElement('td');
      const passBtn = createEl('button', 'Mark PASS', 'btn secondary');
      passBtn.type = 'button';
      passBtn.addEventListener('click', async () => {
        try {
          await api('PATCH', `/api/controls/${encodeURIComponent(c.id)}`, { status: 'PASS', evidenceRef: `VERIFIED-${c.code}` });
          showToast(`Updated ${c.code} -> PASS`);
          await syncAll();
        } catch (err) {
          showToast(err.message);
        }
      });
      tdBtn.appendChild(passBtn);
      tr.appendChild(tdBtn);
      return tr;
    });
    cWrap.appendChild(buildTable(['Program', 'Control Code', 'Requirement', 'Status', 'Action'], cRows));
  }

  async function loadSra() {
    const res = await api('GET', '/api/sra');
    const wrap = qs('#sraTableWrap');
    clearEl(wrap);
    const rows = (res.sraThreats || []).map((s) => {
      const tr = document.createElement('tr');
      tr.appendChild(createEl('td', s.programId));
      tr.appendChild(createEl('td', s.assetName));
      tr.appendChild(createEl('td', `${s.safetyEffect} (${s.requiredDal})`));
      tr.appendChild(createEl('td', s.salLevel));
      tr.appendChild(createEl('td', s.feasibility));
      const tdRes = document.createElement('td');
      tdRes.appendChild(badgeFor(s.residualRisk));
      tr.appendChild(tdRes);
      const tdSt = document.createElement('td');
      tdSt.appendChild(badgeFor(s.status));
      tr.appendChild(tdSt);
      const tdAct = document.createElement('td');
      if (s.status !== 'APPROVED') {
        const btn = createEl('button', 'Approve (AVSR1)', 'btn secondary');
        btn.type = 'button';
        btn.addEventListener('click', async () => {
          const pin = window.prompt('Enter DER/CVE e-Signature PIN to approve DO-326A SRA:');
          if (!pin) return;
          try {
            await api('POST', `/api/sra/${encodeURIComponent(s.id)}/approve`, {
              esigPin: pin,
              signatureMeaning: 'DO326A_SRA_APPROVED',
              mitigationVerified: true,
            });
            showToast(`Approved SRA ${s.id}`);
            await syncAll();
          } catch (err) {
            showToast(err.message);
          }
        });
        tdAct.appendChild(btn);
      } else {
        tdAct.textContent = 'Signed';
      }
      tr.appendChild(tdAct);
      return tr;
    });
    wrap.appendChild(buildTable(['Program', 'Asset', 'Safety / DAL', 'SAL', 'Feasibility', 'Residual', 'Status', 'Action'], rows));
  }

  async function loadFls() {
    const res = await api('GET', '/api/fls');
    const wrap = qs('#flsTableWrap');
    clearEl(wrap);
    const rows = (res.flsPackages || []).map((f) => {
      const tr = document.createElement('tr');
      tr.appendChild(createEl('td', f.programId));
      tr.appendChild(createEl('td', f.flsPartNumber));
      tr.appendChild(createEl('td', f.lruTarget));
      tr.appendChild(createEl('td', f.dalLevel));
      tr.appendChild(createEl('td', `v${f.securityVersion}`));
      tr.appendChild(createEl('td', f.luhCrc32));
      const tdSt = document.createElement('td');
      tdSt.appendChild(badgeFor(f.status));
      tr.appendChild(tdSt);
      const tdAct = document.createElement('td');
      if (f.status === 'PENDING_DER_APPROVAL') {
        const btn = createEl('button', 'Release (AVFL1)', 'btn secondary');
        btn.type = 'button';
        btn.addEventListener('click', async () => {
          const pin = window.prompt('Enter DER/CVE e-Signature PIN for DO-355 FLS Release:');
          if (!pin) return;
          try {
            await api('POST', `/api/fls/${encodeURIComponent(f.id)}/approve`, {
              esigPin: pin,
              signatureMeaning: 'DO355_FLS_RELEASED',
            });
            showToast(`Released FLS ${f.flsPartNumber}`);
            await syncAll();
          } catch (err) {
            showToast(err.message);
          }
        });
        tdAct.appendChild(btn);
      } else {
        tdAct.textContent = f.status;
      }
      tr.appendChild(tdAct);
      return tr;
    });
    wrap.appendChild(buildTable(['Program', 'FLS Part No', 'LRU', 'DAL', 'SecVer', 'CRC32', 'Status', 'Action'], rows));
  }

  async function loadOps() {
    const [occRes, supRes, ptRes, wavRes] = await Promise.all([
      api('GET', '/api/occurrences'),
      api('GET', '/api/suppliers'),
      api('GET', '/api/pentests'),
      api('GET', '/api/waivers'),
    ]);

    const oWrap = qs('#occTableWrap');
    clearEl(oWrap);
    const oRows = (occRes.occurrences || []).map((o) => {
      const tr = document.createElement('tr');
      tr.appendChild(createEl('td', o.programId));
      tr.appendChild(createEl('td', o.title));
      tr.appendChild(createEl('td', o.safetyEffect));
      tr.appendChild(createEl('td', o.eccairsRefNumber || 'UNFILED'));
      const tdSla = document.createElement('td');
      tdSla.appendChild(badgeFor(o.sla && o.sla.slaBreached ? 'BREACHED' : o.status));
      tr.appendChild(tdSla);
      const tdAct = document.createElement('td');
      if (o.status !== 'CLOSED') {
        const btn = createEl('button', 'Close (AVOC1)', 'btn secondary');
        btn.type = 'button';
        btn.addEventListener('click', async () => {
          const ref = window.prompt('Enter ECCAIRS2 / FAA SDR Reference Number:', o.eccairsRefNumber || 'ECCAIRS2-EU-2026-8841');
          const pin = ref ? window.prompt('Enter ISRM/DER e-Signature PIN:') : null;
          if (!ref || !pin) return;
          try {
            await api('POST', `/api/occurrences/${encodeURIComponent(o.id)}/close`, {
              eccairsRefNumber: ref,
              esigPin: pin,
              signatureMeaning: 'ECCAIRS2_OCCURRENCE_CLOSED',
            });
            showToast(`Closed occurrence ${o.id}`);
            await syncAll();
          } catch (err) {
            showToast(err.message);
          }
        });
        tdAct.appendChild(btn);
      } else {
        tdAct.textContent = 'Closed';
      }
      tr.appendChild(tdAct);
      return tr;
    });
    oWrap.appendChild(buildTable(['Program', 'Occurrence', 'Safety', 'ECCAIRS2 Ref', '72h SLA', 'Action'], oRows));

    const sWrap = qs('#suppliersTableWrap');
    clearEl(sWrap);
    const sRows = (supRes.suppliers || []).map((s) => {
      const tr = document.createElement('tr');
      tr.appendChild(createEl('td', s.supplierName));
      tr.appendChild(createEl('td', s.lruComponent));
      tr.appendChild(createEl('td', s.partIsFlowdownSigned ? 'Signed' : 'Pending'));
      const tdSt = document.createElement('td');
      tdSt.appendChild(badgeFor(s.status));
      tr.appendChild(tdSt);
      return tr;
    });
    sWrap.appendChild(buildTable(['Supplier (IS.D.OR.235)', 'LRU Component', 'Flowdown', 'Status'], sRows));

    const pWrap = qs('#pentestsTableWrap');
    clearEl(pWrap);
    const pRows = (ptRes.pentests || []).map((p) => {
      const tr = document.createElement('tr');
      tr.appendChild(createEl('td', p.testScope));
      tr.appendChild(createEl('td', p.labName));
      tr.appendChild(createEl('td', p.criticalFindingsOpen));
      const tdSt = document.createElement('td');
      tdSt.appendChild(badgeFor(p.status));
      tr.appendChild(tdSt);
      return tr;
    });
    pWrap.appendChild(buildTable(['Avionics Bench Test', 'Lab', 'Open Crit', 'Status'], pRows));

    const wWrap = qs('#waiversTableWrap');
    clearEl(wWrap);
    const wRows = (wavRes.waivers || []).map((w) => {
      const tr = document.createElement('tr');
      tr.appendChild(createEl('td', w.requirementCode));
      tr.appendChild(createEl('td', w.justification));
      const tdSt = document.createElement('td');
      tdSt.appendChild(badgeFor(w.status));
      tr.appendChild(tdSt);
      return tr;
    });
    wWrap.appendChild(buildTable(['Waiver Code', 'Justification', 'Status'], wRows));
  }

  async function loadVaultAndPortal() {
    const vaultRes = await api('GET', '/api/vault');
    const vWrap = qs('#vaultTableWrap');
    clearEl(vWrap);
    const vRows = (vaultRes.records || []).map((r) => {
      const tr = document.createElement('tr');
      tr.appendChild(createEl('td', r.title));
      tr.appendChild(createEl('td', r.artifactType));
      tr.appendChild(createEl('td', `${r.retentionMonths}m`));
      tr.appendChild(createEl('td', r.legalHold ? 'LEGAL HOLD' : 'Standard'));
      tr.appendChild(createEl('td', r.shredded ? 'SHREDDED' : 'ENCRYPTED'));
      return tr;
    });
    vWrap.appendChild(buildTable(['Evidence Title', 'Artifact', 'Retention', 'Hold', 'State'], vRows));

    const invWrap = qs('#invitesTableWrap');
    clearEl(invWrap);
    try {
      const invRes = await api('GET', '/api/portal-invites');
      const iRows = (invRes.invites || []).map((i) => {
        const tr = document.createElement('tr');
        tr.appendChild(createEl('td', i.id));
        tr.appendChild(createEl('td', i.programId));
        tr.appendChild(createEl('td', i.recipientName));
        const tdSt = document.createElement('td');
        tdSt.appendChild(badgeFor(i.status));
        tr.appendChild(tdSt);
        return tr;
      });
      invWrap.appendChild(buildTable(['Invite ID', 'Program', 'Recipient', 'Status'], iRows));
    } catch {
      invWrap.appendChild(createEl('p', 'Portal admin permission required to manage DER invites.'));
    }
  }

  async function loadAuditAndWebhooks() {
    const auditRes = await api('GET', '/api/audit');
    const metaEl = qs('#auditMeta');
    if (metaEl) {
      metaEl.textContent = `SHA-256 Chain: ${auditRes.integrity.valid ? 'VALID' : 'TAMPERED'} (${auditRes.integrity.count} entries, head ${String(auditRes.integrity.headHash || '').slice(0, 16)}...)`;
    }
    const aWrap = qs('#auditTableWrap');
    clearEl(aWrap);
    const aRows = (auditRes.entries || []).slice(0, 30).map((e) => {
      const tr = document.createElement('tr');
      tr.appendChild(createEl('td', e.seq));
      tr.appendChild(createEl('td', e.action));
      tr.appendChild(createEl('td', `${e.actorId} (${e.actorRole})`));
      tr.appendChild(createEl('td', e.summary));
      tr.appendChild(createEl('td', String(e.hash || '').slice(0, 14)));
      return tr;
    });
    aWrap.appendChild(buildTable(['#', 'Action', 'Actor', 'Summary', 'Hash'], aRows));

    const whWrap = qs('#webhooksTableWrap');
    clearEl(whWrap);
    try {
      const whRes = await api('GET', '/api/webhooks');
      const wRows = (whRes.webhooks || []).map((w) => {
        const tr = document.createElement('tr');
        tr.appendChild(createEl('td', w.name));
        tr.appendChild(createEl('td', w.url));
        tr.appendChild(createEl('td', (w.events || []).join(', ')));
        return tr;
      });
      whWrap.appendChild(buildTable(['Webhook', 'Target URL', 'Events'], wRows));
    } catch {
      whWrap.appendChild(createEl('p', 'Webhook permission required.'));
    }
  }

  async function syncAll() {
    try {
      await loadOverview();
      await loadProgramsAndControls();
      await loadSra();
      await loadFls();
      await loadOps();
      await loadVaultAndPortal();
      await loadAuditAndWebhooks();
    } catch (err) {
      showToast(err.message);
    }
  }

  function downloadAuthenticated(route, filename) {
    fetch(route, { headers: { 'X-API-Key': activeApiKey } })
      .then((res) => {
        if (!res.ok) throw new Error(`Export failed: HTTP ${res.status}`);
        return res.blob();
      })
      .then((blob) => {
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
      })
      .catch((err) => showToast(err.message));
  }

  function bindEvents() {
    qsa('.nav-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        qsa('.nav-btn').forEach((b) => b.classList.remove('active'));
        qsa('.view-panel').forEach((p) => p.classList.remove('active'));
        btn.classList.add('active');
        const target = qs(`#${btn.dataset.view}`);
        if (target) target.classList.add('active');
      });
    });

    qs('#personaSelect').addEventListener('change', (ev) => {
      activeApiKey = ev.target.value;
      qs('#apiKeyInput').value = activeApiKey;
      syncAll();
    });

    qs('#apiKeyInput').addEventListener('change', (ev) => {
      activeApiKey = ev.target.value.trim();
      syncAll();
    });

    qs('#refreshAllBtn').addEventListener('click', syncAll);

    qs('#runRadarBtn').addEventListener('click', async () => {
      try {
        const res = await api('POST', '/api/radar/run', {});
        showToast(`Radar ${res.runId}: ${res.passingPrograms}/${res.programsEvaluated} PASS`);
        await syncAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    qs('#toggleFreezeBtn').addEventListener('click', async () => {
      try {
        await api('POST', '/api/governance/freeze', {
          scope: 'GLOBAL',
          frozen: !globalFrozen,
          reason: !globalFrozen ? 'Emergency EASA/FAA Airworthiness Security Directive Freeze' : '',
        });
        showToast(!globalFrozen ? 'Global Freeze ENABLED' : 'Global Freeze LIFTED');
        await syncAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    qs('#rotateJwksBtn').addEventListener('click', async () => {
      try {
        const res = await api('POST', '/api/keys/rotate', {});
        showToast(`Rotated Ed25519 JWKS active key to ${res.activeKid}`);
        await syncAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    qs('#programForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const fd = new FormData(ev.target);
      try {
        await api('POST', '/api/programs', Object.fromEntries(fd.entries()));
        ev.target.reset();
        showToast('Aircraft program registered');
        await syncAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    qs('#sraForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const fd = new FormData(ev.target);
      try {
        await api('POST', '/api/sra', Object.fromEntries(fd.entries()));
        ev.target.reset();
        showToast('DO-326A SRA threat scored & logged');
        await syncAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    qs('#flsForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const fd = new FormData(ev.target);
      const payload = Object.fromEntries(fd.entries());
      payload.previousSecurityVersion = Number(payload.previousSecurityVersion);
      payload.securityVersion = Number(payload.securityVersion);
      payload.arinc827SignaturePresent = true;
      payload.weightOnWheelsInterlockVerified = true;
      payload.rollbackVerified = true;
      payload.mcdcCoverageVerified = true;
      payload.scrApproved = true;
      try {
        await api('POST', '/api/fls', payload);
        ev.target.reset();
        showToast('DO-355 FLS package submitted');
        await syncAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    qs('#occForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const fd = new FormData(ev.target);
      try {
        await api('POST', '/api/occurrences', Object.fromEntries(fd.entries()));
        ev.target.reset();
        showToast('IS.D.OR.230 cyber occurrence logged with 72h ECCAIRS2 timer');
        await syncAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    qs('#vaultForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const fd = new FormData(ev.target);
      try {
        await api('POST', '/api/vault', Object.fromEntries(fd.entries()));
        ev.target.reset();
        showToast('Encrypted evidence stored in 15-year Airworthiness Vault');
        await syncAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    qs('#rotateKekBtn').addEventListener('click', async () => {
      try {
        const res = await api('POST', '/api/vault/rotate-kek', {});
        showToast(`Vault KEK rotated to ${res.newKekId} (${res.rewrapped} DEKs rewrapped)`);
        await syncAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    qs('#inviteForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const fd = new FormData(ev.target);
      try {
        const res = await api('POST', '/api/portal-invites', Object.fromEntries(fd.entries()));
        ev.target.reset();
        showToast(`Created invite ${res.invite.id} | PIN: ${res.oneTimePin}`);
        await syncAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    qs('#webhookForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const fd = new FormData(ev.target);
      try {
        await api('POST', '/api/webhooks', Object.fromEntries(fd.entries()));
        ev.target.reset();
        showToast('Webhook registered');
        await syncAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    qs('#expProgramsCsv').addEventListener('click', () => downloadAuthenticated('/api/exports/programs.csv', 'avsecforge-programs.csv'));
    qs('#expSraCsv').addEventListener('click', () => downloadAuthenticated('/api/exports/sra.csv', 'avsecforge-do326a-sra.csv'));
    qs('#expFlsCsv').addEventListener('click', () => downloadAuthenticated('/api/exports/fls.csv', 'avsecforge-do355-fls.csv'));
    qs('#expOccCsv').addEventListener('click', () => downloadAuthenticated('/api/exports/occurrences.csv', 'avsecforge-eccairs2-occurrences.csv'));

    qs('#openDossierBtn').addEventListener('click', () => {
      const targetProg = currentPrograms[0] ? currentPrograms[0].id : 'prog_a350_fms';
      downloadAuthenticated(`/api/programs/${encodeURIComponent(targetProg)}/dossier.html`, `${targetProg}-airworthiness-dossier.html`);
    });
  }

  document.addEventListener('DOMContentLoaded', () => {
    bindEvents();
    syncAll();
  });
})();
