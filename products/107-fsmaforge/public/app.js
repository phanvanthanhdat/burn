(function () {
  'use strict';

  const roleSelect = document.getElementById('roleKeySelect');
  const sseBadge = document.getElementById('sseBadge');
  const toast = document.getElementById('globalToast');
  let eventSource = null;

  function apiKey() {
    return roleSelect.value;
  }

  function showToast(msg, isError) {
    toast.textContent = msg;
    toast.className = isError ? 'status-banner error' : 'status-banner ok';
    setTimeout(() => {
      toast.classList.add('hidden');
    }, 4500);
  }

  async function api(method, url, body) {
    const headers = { 'X-API-Key': apiKey(), Accept: 'application/json' };
    const init = { method, headers };
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(body);
    }
    const res = await fetch(url, init);
    const data = await res.json();
    if (!res.ok) throw new Error(data.message || 'Request failed (' + res.status + ')');
    return data;
  }

  async function downloadWithKey(url, filename) {
    const res = await fetch(url, { headers: { 'X-API-Key': apiKey() } });
    if (!res.ok) throw new Error('Export failed (' + res.status + ')');
    const text = await res.text();
    const blob = new Blob([text], { type: 'text/csv;charset=utf-8' });
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = filename;
    link.click();
    URL.revokeObjectURL(link.href);
  }

  function cell(tr, text) {
    const td = document.createElement('td');
    td.textContent = text === null || text === undefined ? '—' : String(text);
    tr.appendChild(td);
  }

  function pillCell(tr, status) {
    const td = document.createElement('td');
    const span = document.createElement('span');
    const up = String(status || '').toUpperCase();
    span.textContent = up;
    if (['PASS', 'IN_SPEC', 'VERIFIED_APPROVED', 'CERTIFIED_PASS', 'CLOSED', 'ACTIVE', 'DISPOSITIONED'].includes(up)) {
      span.className = 'pill pill-pass';
    } else if (['BLOCKED', 'QUARANTINED_OPEN', 'FAIL', 'FAILED', 'OPEN', 'FROZEN', 'REVOKED'].includes(up)) {
      span.className = 'pill pill-blocked';
    } else {
      span.className = 'pill pill-warn';
    }
    td.appendChild(span);
    tr.appendChild(td);
  }

  function connectSse() {
    if (eventSource) {
      eventSource.close();
      eventSource = null;
    }
    eventSource = new EventSource('/api/stream?apiKey=' + encodeURIComponent(apiKey()));
    eventSource.addEventListener('connected', () => {
      sseBadge.textContent = 'SSE: Live';
      sseBadge.className = 'pill pill-pass';
    });
    eventSource.onerror = () => {
      sseBadge.textContent = 'SSE: Reconnecting';
      sseBadge.className = 'pill pill-warn';
    };
  }

  async function loadAll() {
    try {
      const [overview, prodData, ctrlData, cteData, ccpData, fsvpData, recData, drillData, vaultData, auditData] =
        await Promise.all([
          api('GET', '/api/overview'),
          api('GET', '/api/products'),
          api('GET', '/api/controls'),
          api('GET', '/api/cte-events'),
          api('GET', '/api/ccp-checks'),
          api('GET', '/api/fsvp-suppliers'),
          api('GET', '/api/recalls'),
          api('GET', '/api/mock-drills'),
          api('GET', '/api/vault'),
          api('GET', '/api/audit'),
        ]);

      // KPIs
      const s = overview.summary;
      const kpis = [
        ['FTL Facilities Passing', s.productsPassing + ' / ' + s.productsTotal],
        ['CTE/KDE Events Logged', String(s.cteEventsTotal)],
        ['Tracked Lot Codes (TLC)', String(s.uniqueTlcsCount)],
        ['Open HACCP CCP Holds', String(s.openCcpDeviations)],
        ['FSVP Verified Suppliers', s.fsvpVerified + ' / ' + (s.fsvpVerified + s.fsvpPending)],
        ['Active Recalls', String(s.openRecalls)],
        ['2-Yr Encrypted Vault', String(s.vaultRecordsActive)],
        ['Recall Exposure (USD)', s.totalExposureUsd],
      ];
      const kpiGrid = document.getElementById('kpiGrid');
      kpiGrid.textContent = '';
      for (const [label, val] of kpis) {
        const div = document.createElement('div');
        div.className = 'kpi-card';
        const l = document.createElement('div');
        l.className = 'kpi-label';
        l.textContent = label;
        const v = document.createElement('div');
        v.className = 'kpi-value';
        v.textContent = val;
        div.appendChild(l);
        div.appendChild(v);
        kpiGrid.appendChild(div);
      }

      // Overview Gates
      const og = document.getElementById('overviewGatesBody');
      og.textContent = '';
      for (const g of overview.gates || []) {
        const tr = document.createElement('tr');
        cell(tr, g.productName);
        cell(tr, g.region);
        cell(tr, g.ftlCategory);
        pillCell(tr, g.decision);
        cell(tr, g.readinessPct + '%');
        cell(tr, g.openCcpDeviations);
        cell(tr, g.openRecallsCount);
        cell(tr, g.exposure.totalExposureUsd);
        og.appendChild(tr);
      }

      // Products
      const pb = document.getElementById('productsTableBody');
      pb.textContent = '';
      for (const p of prodData.products || []) {
        const tr = document.createElement('tr');
        cell(tr, p.id + ' / ' + p.sku);
        cell(tr, p.name);
        cell(tr, p.gtin14);
        cell(tr, p.facilityGln);
        cell(tr, p.fdaFfrn);
        cell(tr, p.classification.fsma204Scope);
        pillCell(tr, p.gate.decision);
        const td = document.createElement('td');
        const link = document.createElement('a');
        link.href = '/api/products/' + encodeURIComponent(p.id) + '/dossier.html?apiKey=' + encodeURIComponent(apiKey());
        link.target = '_blank';
        link.className = 'btn btn-secondary';
        link.textContent = 'A4 Dossier';
        td.appendChild(link);
        tr.appendChild(td);
        pb.appendChild(tr);
      }

      // Controls
      const cb = document.getElementById('controlsTableBody');
      cb.textContent = '';
      for (const c of ctrlData.controls || []) {
        const tr = document.createElement('tr');
        cell(tr, c.productId);
        cell(tr, c.code);
        cell(tr, c.framework);
        cell(tr, c.section);
        cell(tr, c.title);
        pillCell(tr, c.status);
        cb.appendChild(tr);
      }

      // CTE Events
      const cteb = document.getElementById('cteTableBody');
      cteb.textContent = '';
      for (const e of cteData.events || []) {
        const tr = document.createElement('tr');
        cell(tr, e.cteType);
        cell(tr, e.tlc || 'PRE-LOT');
        cell(tr, e.productId);
        cell(tr, e.eventDate);
        cell(tr, e.quantity + ' ' + e.unit);
        cell(tr, e.locationGln);
        cell(tr, e.recordedTempC !== null ? e.recordedTempC + '°C' : '—');
        cell(tr, e.referenceDocNumber || e.sourceHarvestRef || '—');
        cteb.appendChild(tr);
      }

      // CCP Checks
      const ccpb = document.getElementById('ccpTableBody');
      ccpb.textContent = '';
      for (const c of ccpData.checks || []) {
        const tr = document.createElement('tr');
        cell(tr, c.ccpCode);
        cell(tr, c.ccpType);
        cell(tr, c.tlc || '—');
        cell(tr, c.measuredValue !== null ? c.measuredValue + ' ' + c.unit : '—');
        cell(tr, c.criticalLimitText);
        pillCell(tr, c.status);
        cell(tr, c.dispositionAction || '—');
        ccpb.appendChild(tr);
      }

      // FSVP
      const fb = document.getElementById('fsvpTableBody');
      fb.textContent = '';
      for (const f of fsvpData.suppliers || []) {
        const tr = document.createElement('tr');
        cell(tr, f.supplierName);
        cell(tr, f.countryCode);
        cell(tr, f.dunsNumber);
        cell(tr, f.fdaFfrn);
        cell(tr, f.gfsiScheme);
        cell(tr, f.sahcodhaHazard ? 'YES (Annual Onsite)' : 'NO');
        pillCell(tr, f.status);
        fb.appendChild(tr);
      }

      // Recalls
      const rb = document.getElementById('recallsTableBody');
      rb.textContent = '';
      for (const r of recData.recalls || []) {
        const tr = document.createElement('tr');
        cell(tr, r.id);
        cell(tr, r.recallClass);
        cell(tr, r.affectedTlc || '—');
        cell(tr, r.hazardCategory);
        cell(tr, r.affectedUnits);
        cell(tr, r.clock.fdaSortableDeadlineAt);
        pillCell(tr, r.status);
        rb.appendChild(tr);
      }

      // Mock Drills
      const db = document.getElementById('drillsTableBody');
      db.textContent = '';
      for (const d of drillData.drills || []) {
        const tr = document.createElement('tr');
        cell(tr, d.id);
        cell(tr, d.targetTlc);
        cell(tr, d.elapsedMinutes + ' min');
        cell(tr, d.massBalanceRecoveryPct + '%');
        cell(tr, d.meetsGfsi4h ? 'PASS (<=4h)' : 'OVER 4h');
        pillCell(tr, d.status);
        db.appendChild(tr);
      }

      // Vault
      const vb = document.getElementById('vaultTableBody');
      vb.textContent = '';
      for (const v of vaultData.records || []) {
        const tr = document.createElement('tr');
        cell(tr, v.id);
        cell(tr, v.artifactType);
        cell(tr, v.title);
        cell(tr, v.region);
        cell(tr, v.retentionMonths + ' months');
        cell(tr, v.legalHold ? 'LOCKED' : 'None');
        pillCell(tr, v.shredded ? 'SHREDDED' : 'ACTIVE');
        vb.appendChild(tr);
      }

      // Freeze controls
      const fc = document.getElementById('freezeControls');
      fc.textContent = '';
      for (const [reg, info] of Object.entries(overview.regionFreezes || {})) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn btn-secondary';
        btn.textContent = reg + ': ' + (info.active ? 'Release Freeze' : 'Activate Inspection Freeze');
        btn.addEventListener('click', async () => {
          try {
            await api('POST', '/api/governance/freeze', { region: reg, active: !info.active });
            showToast('Updated inspection freeze for ' + reg, false);
            await loadAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        fc.appendChild(btn);
      }

      // Audit chain
      document.getElementById('auditVerificationLine').textContent =
        'SHA-256 Chain Valid: ' +
        auditData.verification.valid +
        ' | Entries: ' +
        auditData.verification.count +
        ' | Head: ' +
        String(auditData.verification.headHash || '').slice(0, 16) +
        '...';
      const ab = document.getElementById('auditTableBody');
      ab.textContent = '';
      for (const a of (auditData.entries || []).slice(0, 25)) {
        const tr = document.createElement('tr');
        cell(tr, a.seq);
        cell(tr, a.ts);
        cell(tr, a.action);
        cell(tr, a.actorRole);
        cell(tr, a.resourceType + ':' + a.resourceId);
        cell(tr, a.summary);
        ab.appendChild(tr);
      }

      // Portal invites (best-effort for roles with portal:admin)
      const ib = document.getElementById('invitesTableBody');
      ib.textContent = '';
      try {
        const invData = await api('GET', '/api/portal/invites');
        for (const inv of invData.invites || []) {
          const tr = document.createElement('tr');
          cell(tr, inv.id);
          cell(tr, inv.partnerName);
          cell(tr, inv.partnerType);
          cell(tr, inv.region);
          cell(tr, (inv.productIds || []).join(', '));
          pillCell(tr, inv.status);
          ib.appendChild(tr);
        }
      } catch {
        const tr = document.createElement('tr');
        cell(tr, 'Role lacks portal:admin permission');
        ib.appendChild(tr);
      }
    } catch (err) {
      showToast(err.message, true);
    }
  }

  // Navigation Tabs
  document.getElementById('navTabs').addEventListener('click', (ev) => {
    const btn = ev.target.closest('.tab');
    if (!btn) return;
    document.querySelectorAll('.tab').forEach((t) => t.classList.remove('active'));
    document.querySelectorAll('.view').forEach((v) => v.classList.remove('active'));
    btn.classList.add('active');
    const target = document.getElementById(btn.getAttribute('data-view'));
    if (target) target.classList.add('active');
  });

  // Actions
  document.getElementById('refreshAllBtn').addEventListener('click', loadAll);
  roleSelect.addEventListener('change', () => {
    connectSse();
    loadAll();
  });

  document.getElementById('runRadarBtn').addEventListener('click', async () => {
    try {
      const snap = await api('POST', '/api/radar/run', { force: true });
      showToast('Radar complete: ' + snap.passingProducts + '/' + snap.productsScanned + ' passing', false);
      await loadAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('downloadFdaCsvBtn').addEventListener('click', () => {
    downloadWithKey('/api/exports/fda-sortable.csv', 'fsma204-fda-sortable-spreadsheet.csv').catch((e) =>
      showToast(e.message, true)
    );
  });
  document.getElementById('exportProductsCsvBtn').addEventListener('click', () => {
    downloadWithKey('/api/exports/products.csv', 'fsmaforge-products.csv').catch((e) => showToast(e.message, true));
  });
  document.getElementById('exportCcpCsvBtn').addEventListener('click', () => {
    downloadWithKey('/api/exports/ccp-deviations.csv', 'fsmaforge-ccp-deviations.csv').catch((e) =>
      showToast(e.message, true)
    );
  });
  document.getElementById('exportRecallsCsvBtn').addEventListener('click', () => {
    downloadWithKey('/api/exports/recalls.csv', 'fsmaforge-recalls.csv').catch((e) => showToast(e.message, true));
  });
  document.getElementById('rotateKekBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/vault/rotate-kek', {});
      showToast('Rotated KEK to ' + res.newKekId + ' (' + res.rewrapped + ' DEKs re-wrapped)', false);
      await loadAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('traceLotForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const tlc = document.getElementById('traceTlcInput').value.trim();
      const trace = await api('GET', '/api/lots/' + encodeURIComponent(tlc) + '/trace');
      document.getElementById('traceOutput').textContent = JSON.stringify(trace, null, 2);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('allergenScanForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const ingredientStatement = document.getElementById('allergenIngredients').value;
      const declaredRaw = document.getElementById('allergenDeclared').value.trim();
      const declaredAllergens = declaredRaw ? declaredRaw.split(',').map((s) => s.trim()) : [];
      const res = await api('POST', '/api/tools/scan-allergens', { ingredientStatement, declaredAllergens });
      document.getElementById('allergenScanOutput').textContent = JSON.stringify(res, null, 2);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  connectSse();
  loadAll();
})();
