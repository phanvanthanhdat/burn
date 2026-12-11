'use strict';

(function () {
  const state = {
    apiKey: 'psf_ciso_demo_key_2026',
    esigPin: '116401',
    activeView: 'overview',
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
    const bar = document.getElementById('toastBar');
    bar.textContent = msg;
    bar.classList.remove('hidden');
  }

  async function api(method, url, body) {
    const headers = { 'X-API-Key': state.apiKey };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(url, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let json = null;
    try {
      json = JSON.parse(text);
    } catch {
      json = null;
    }
    if (!res.ok) {
      throw new Error((json && json.error) || `HTTP ${res.status}`);
    }
    return json !== null ? json : text;
  }

  function badgeClass(val) {
    const up = String(val || '').toUpperCase();
    if (up === 'PASS' || up === 'APPROVED' || up === 'VERIFIED' || up === 'CLOSED' || up === 'PATCHED' || up === 'ACTIVE') {
      return 'badge pass';
    }
    if (up === 'FROZEN') return 'badge frozen';
    if (up === 'IN_PROGRESS' || up === 'PENDING' || up === 'PENDING_CISO' || up === 'PENDING_APPROVAL') {
      return 'badge warn';
    }
    return 'badge blocked';
  }

  async function loadOverview() {
    const data = await api('GET', '/api/overview');
    const kpiGrid = document.getElementById('kpiGrid');
    clearNode(kpiGrid);
    const kpis = [
      ['Total Corridors', `${data.totalCorridors}`],
      ['TSA Gate PASS', `${data.corridorsPassed}`],
      ['Blocked / Frozen', `${data.corridorsBlocked} / ${data.corridorsFrozen}`],
      ['Critical Cyber Systems', `${data.totalCcsSystems}`],
      ['Open CISA Incidents', `${data.openIncidents}`],
      ['Combined Exposure', data.totalExposureFormatted],
    ];
    for (const [label, value] of kpis) {
      const card = el('div', { className: 'card' });
      card.append(el('div', { className: 'kpi-label' }, label), el('div', { className: 'kpi-value' }, value));
      kpiGrid.append(card);
    }

    const tbody = document.getElementById('overviewGatesBody');
    clearNode(tbody);
    for (const g of data.corridorGates || []) {
      const tr = el('tr');
      tr.append(
        el('td', null, g.corridorName),
        el('td', null, g.phmsaOpid),
        el('td', null, g.api1164ZoneId),
        el('td', null, g.tsaRegion),
        el('td', null, `${g.controlsVerified}/${g.controlsTotal} (${g.controlScorePct}%)`)
      );
      const tdDec = el('td');
      tdDec.append(el('span', { className: badgeClass(g.decision) }, g.decision));
      tr.append(tdDec, el('td', null, g.exposure.totalExposureFormatted));

      const tdAct = el('td');
      const certBtn = el('button', { type: 'button', className: 'secondary' }, 'Certify PSCR1');
      certBtn.addEventListener('click', async () => {
        try {
          const out = await api('POST', `/api/corridors/${encodeURIComponent(g.corridorId)}/certify`, {
            esigPin: state.esigPin,
            signatureMeaning: 'TSA_SD02E_CORRIDOR_CIP_CERTIFIED',
          });
          showToast(`Issued PSCR1 certificate (kid ${out.kid}) for ${g.corridorName}`);
          await refreshAll();
        } catch (err) {
          showToast(`Certification blocked: ${err.message}`);
        }
      });
      tdAct.append(certBtn);
      tr.append(tdAct);
      tbody.append(tr);
    }
  }

  async function loadControls() {
    const data = await api('GET', '/api/controls');
    const tbody = document.getElementById('controlsBody');
    clearNode(tbody);
    for (const c of data.controls || []) {
      const tr = el('tr');
      tr.append(el('td', null, c.corridorId), el('td', null, c.code), el('td', null, c.pillar), el('td', null, c.title));
      const tdSt = el('td');
      tdSt.append(el('span', { className: badgeClass(c.status) }, c.status));
      tr.append(tdSt);
      const tdAct = el('td');
      if (c.status !== 'VERIFIED') {
        const btn = el('button', { type: 'button', className: 'secondary' }, 'Verify');
        btn.addEventListener('click', async () => {
          try {
            await api('PATCH', `/api/controls/${encodeURIComponent(c.id)}`, {
              status: 'VERIFIED',
              evidenceSummary: 'Verified in PipeSecForge Command Studio',
            });
            showToast(`Verified ${c.code}`);
            await refreshAll();
          } catch (err) {
            showToast(`Control update failed: ${err.message}`);
          }
        });
        tdAct.append(btn);
      } else {
        tdAct.append(el('span', null, 'Compliant'));
      }
      tr.append(tdAct);
      tbody.append(tr);
    }
  }

  async function loadCcs() {
    const data = await api('GET', '/api/ccs');
    const tbody = document.getElementById('ccsBody');
    clearNode(tbody);
    for (const s of data.ccsSystems || []) {
      const tr = el('tr');
      tr.append(
        el('td', null, `${s.name} (${s.assetType})`),
        el('td', null, s.corridorId),
        el('td', null, `${s.api1164ZoneId} / L${s.purdueLevel}`),
        el(
          'td',
          null,
          `DMZ:${s.itOtSegmentedDmz ? 'Y' : 'N'} MFA:${s.phishingResistantMfa ? 'Y' : 'N'} Diode:${
            s.unidirectionalDiodeOrBreak ? 'Y' : 'N'
          } IDS:${s.passiveOtIdsActive ? 'Y' : 'N'}`
        )
      );
      const tdSt = el('td');
      tdSt.append(el('span', { className: badgeClass(s.approvalStatus) }, s.approvalStatus));
      tr.append(tdSt);
      const tdAct = el('td');
      if (s.approvalStatus !== 'APPROVED') {
        const btn = el('button', { type: 'button', className: 'secondary' }, 'Approve PSCS1');
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/ccs/${encodeURIComponent(s.id)}/approve`, {
              esigPin: state.esigPin,
              signatureMeaning: 'API1164_CCS_SEGMENTATION_APPROVED',
              itOtSegmentedDmz: true,
              phishingResistantMfa: true,
              unidirectionalDiodeOrBreak: true,
              passiveOtIdsActive: true,
              separateOtDirectory: true,
            });
            showToast(`Approved CCS ${s.name}`);
            await refreshAll();
          } catch (err) {
            showToast(`CCS approval failed: ${err.message}`);
          }
        });
        tdAct.append(btn);
      } else {
        tdAct.append(el('span', null, 'Certified'));
      }
      tr.append(tdAct);
      tbody.append(tr);
    }
  }

  async function loadAssessmentsAndVendors() {
    const [asmData, vndData, wavData] = await Promise.all([
      api('GET', '/api/assessments'),
      api('GET', '/api/vendors'),
      api('GET', '/api/waivers'),
    ]);
    const tbody = document.getElementById('assessmentsBody');
    clearNode(tbody);
    for (const a of asmData.assessments || []) {
      const tr = el('tr');
      tr.append(
        el('td', null, a.title),
        el('td', null, a.stage),
        el('td', null, `${a.annualCoveragePct}%`),
        el('td', null, `${a.itOtDisconnectMinutes}m`),
        el('td', null, `Crit:${a.criticalFindingsCount} High:${a.highFindingsCount}`)
      );
      const tdSt = el('td');
      tdSt.append(el('span', { className: badgeClass(a.status) }, a.status));
      tr.append(tdSt);
      tbody.append(tr);
    }

    const vwBody = document.getElementById('vendorsWaiversBody');
    clearNode(vwBody);
    for (const v of vndData.vendors || []) {
      const tr = el('tr');
      tr.append(el('td', null, `${v.vendorName} — ${v.productLine}`), el('td', null, v.corridorId), el('td', null, 'SCADA_VENDOR'));
      const tdSt = el('td');
      tdSt.append(el('span', { className: badgeClass(v.status) }, v.status));
      tr.append(tdSt);
      vwBody.append(tr);
    }
    for (const w of wavData.waivers || []) {
      const tr = el('tr');
      tr.append(el('td', null, `${w.waivedRef}: ${w.justification}`), el('td', null, w.corridorId), el('td', null, 'TSA_ALT_MEASURE'));
      const tdSt = el('td');
      tdSt.append(el('span', { className: badgeClass(w.status) }, w.status));
      tr.append(tdSt);
      vwBody.append(tr);
    }
  }

  async function loadIncidentsAndAccess() {
    const [incData, accData] = await Promise.all([api('GET', '/api/incidents'), api('GET', '/api/access')]);
    const tbody = document.getElementById('incidentsBody');
    clearNode(tbody);
    for (const i of incData.incidents || []) {
      const tr = el('tr');
      const clock = i.evaluation && i.evaluation.cisaOverdue ? 'BREACHED (>24h)' : `${i.evaluation.hoursRemainingCisa24h}h left`;
      tr.append(
        el('td', null, i.category),
        el('td', null, i.corridorId),
        el('td', null, i.severity),
        el('td', null, clock),
        el('td', null, i.islandModeFallbackReady ? 'READY' : 'UNCONFIRMED')
      );
      const tdSt = el('td');
      tdSt.append(el('span', { className: badgeClass(i.status) }, i.status));
      tr.append(tdSt);
      const tdAct = el('td');
      if (i.status !== 'CLOSED') {
        const notifyBtn = el('button', { type: 'button', className: 'secondary' }, 'File CISA 24h');
        notifyBtn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/incidents/${encodeURIComponent(i.id)}/notify`, {
              cisaNotified: true,
              tsaCoordNotified: true,
              islandModeFallbackReady: true,
            });
            showToast(`Filed CISA & TSA Coordinator notifications for ${i.id}`);
            await refreshAll();
          } catch (err) {
            showToast(`Notify failed: ${err.message}`);
          }
        });
        tdAct.append(notifyBtn);
      } else {
        tdAct.append(el('span', null, 'Closed'));
      }
      tr.append(tdAct);
      tbody.append(tr);
    }

    const accBody = document.getElementById('accessBody');
    clearNode(accBody);
    for (const m of accData.items || []) {
      const tr = el('tr');
      tr.append(
        el('td', null, m.title),
        el('td', null, m.kind),
        el('td', null, m.corridorId),
        el('td', null, m.cveId || m.vendorName || '-')
      );
      const tdSt = el('td');
      tdSt.append(el('span', { className: badgeClass(m.status) }, m.status));
      tr.append(tdSt);
      accBody.append(tr);
    }
  }

  async function loadVaultAndPortal() {
    const [vaultData, invData] = await Promise.all([api('GET', '/api/vault'), api('GET', '/api/portal/invites')]);
    const tbody = document.getElementById('vaultBody');
    clearNode(tbody);
    for (const r of vaultData.records || []) {
      const tr = el('tr');
      tr.append(
        el('td', null, r.title),
        el('td', null, r.artifactType),
        el('td', null, `${r.retentionMonths} months`),
        el('td', null, r.legalHold ? 'LEGAL HOLD' : 'Standard'),
        el('td', null, r.shredded ? 'SHREDDED' : 'ENCRYPTED')
      );
      tbody.append(tr);
    }

    const invBody = document.getElementById('invitesBody');
    clearNode(invBody);
    for (const inv of invData.invites || []) {
      const tr = el('tr');
      tr.append(
        el('td', null, inv.inviteCode),
        el('td', null, inv.portalRole),
        el('td', null, inv.organization),
        el('td', null, inv.corridorId)
      );
      const tdSt = el('td');
      tdSt.append(el('span', { className: badgeClass(inv.status) }, inv.status));
      tr.append(tdSt);
      invBody.append(tr);
    }
  }

  async function loadGovernance() {
    const [auditData, verifyData] = await Promise.all([api('GET', '/api/audit?limit=40'), api('GET', '/api/audit/verify')]);
    document.getElementById('auditStatusText').textContent = `SHA-256 Audit Chain: ${
      verifyData.valid ? 'VALID' : 'TAMPERED'
    } (${verifyData.count} entries)`;
    const tbody = document.getElementById('auditBody');
    clearNode(tbody);
    for (const e of auditData.entries || []) {
      const tr = el('tr');
      tr.append(
        el('td', null, `#${e.seq}`),
        el('td', null, e.action),
        el('td', null, `${e.actorId} (${e.actorRole})`),
        el('td', null, `${e.resourceType}:${e.resourceId}`),
        el('td', null, e.summary)
      );
      tbody.append(tr);
    }
  }

  async function refreshAll() {
    try {
      await Promise.all([
        loadOverview(),
        loadControls(),
        loadCcs(),
        loadAssessmentsAndVendors(),
        loadIncidentsAndAccess(),
        loadVaultAndPortal(),
        loadGovernance(),
      ]);
    } catch (err) {
      showToast(`Sync error: ${err.message}`);
    }
  }

  function switchView(viewName) {
    state.activeView = viewName;
    document.querySelectorAll('.view-section').forEach((sec) => {
      sec.classList.toggle('hidden', sec.id !== `view-${viewName}`);
    });
    document.querySelectorAll('#sidebarNav .nav-btn').forEach((btn) => {
      btn.classList.toggle('active', btn.getAttribute('data-view') === viewName);
    });
  }

  document.getElementById('sidebarNav').addEventListener('click', (ev) => {
    const btn = ev.target.closest('.nav-btn');
    if (!btn) return;
    switchView(btn.getAttribute('data-view'));
  });

  document.getElementById('connectBtn').addEventListener('click', () => {
    state.apiKey = document.getElementById('apiKeyInput').value.trim();
    state.esigPin = document.getElementById('esigPinInput').value.trim();
    showToast('Connected with updated credentials');
    refreshAll();
  });

  document.getElementById('refreshAllBtn').addEventListener('click', () => refreshAll());

  document.getElementById('runRadarBtn').addEventListener('click', async () => {
    try {
      const r = await api('POST', '/api/radar/run', {});
      showToast(`Corridor Posture Radar complete: ${r.alertsCount} alerts, Ed25519 PSPR1 kid ${r.kid}`);
      await refreshAll();
    } catch (err) {
      showToast(`Radar failed: ${err.message}`);
    }
  });

  document.getElementById('corridorForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await api('POST', '/api/corridors', {
        name: document.getElementById('corName').value.trim(),
        operatorName: document.getElementById('corOperator').value.trim(),
        phmsaOpid: document.getElementById('corOpid').value.trim(),
        api1164ZoneId: document.getElementById('corZone').value.trim(),
        pipelineDomain: document.getElementById('corDomain').value,
        tsaRegion: document.getElementById('corRegion').value,
      });
      showToast('Pipeline corridor registered with 12 TSA SD-02E controls');
      ev.target.reset();
      await refreshAll();
    } catch (err) {
      showToast(`Corridor registration failed: ${err.message}`);
    }
  });

  document.getElementById('exportCcsCsvBtn').addEventListener('click', async () => {
    try {
      const csv = await api('GET', '/api/exports/ccs.csv');
      showToast(`Exported CCS CSV (${csv.length} bytes, UTF-8 BOM + formula-safe)`);
    } catch (err) {
      showToast(`Export failed: ${err.message}`);
    }
  });

  document.getElementById('exportIncidentsCsvBtn').addEventListener('click', async () => {
    try {
      const csv = await api('GET', '/api/exports/incidents.csv');
      showToast(`Exported Incidents CSV (${csv.length} bytes)`);
    } catch (err) {
      showToast(`Export failed: ${err.message}`);
    }
  });

  document.getElementById('rotateKekBtn').addEventListener('click', async () => {
    try {
      const rot = await api('POST', '/api/vault/rotate-kek', {});
      showToast(`Vault KEK rotated to ${rot.newKekId} (${rot.rewrapped} DEKs rewrapped)`);
      await refreshAll();
    } catch (err) {
      showToast(`KEK rotation failed: ${err.message}`);
    }
  });

  document.getElementById('rotateEd25519Btn').addEventListener('click', async () => {
    try {
      const rot = await api('POST', '/api/keys/rotate', {});
      showToast(`Ed25519 JWKS rotated to ${rot.activeKid}`);
      await refreshAll();
    } catch (err) {
      showToast(`Key rotation failed: ${err.message}`);
    }
  });

  document.getElementById('verifyAuditBtn').addEventListener('click', async () => {
    try {
      const v = await api('GET', '/api/audit/verify');
      showToast(`Audit Chain Integrity: ${v.valid ? 'VALID' : 'BROKEN'} (${v.count} entries)`);
    } catch (err) {
      showToast(`Audit verify failed: ${err.message}`);
    }
  });

  refreshAll();
})();
