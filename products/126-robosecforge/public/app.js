'use strict';

(function () {
  const apiKeySelect = document.getElementById('apiKeySelect');
  const refreshBtn = document.getElementById('refreshBtn');
  const radarBtn = document.getElementById('radarBtn');
  const freezeBtn = document.getElementById('freezeBtn');
  const statusBanner = document.getElementById('statusBanner');
  const sseStatus = document.getElementById('sseStatus');
  const createCellForm = document.getElementById('createCellForm');
  const calcEnvelopeForm = document.getElementById('calcEnvelopeForm');
  const calcEnvelopeOutput = document.getElementById('calcEnvelopeOutput');
  const rotateKekBtn = document.getElementById('rotateKekBtn');
  const rotateJwksBtn = document.getElementById('rotateJwksBtn');
  const exportPreview = document.getElementById('exportPreview');
  const downloadExportBtn = document.getElementById('downloadExportBtn');

  let activeFreeze = false;
  let eventSource = null;
  let sseRefreshTimer = null;
  let lastExportBlob = null;
  let lastExportFilename = 'robosecforge-export.txt';

  const SSE_DOMAIN_EVENTS = [
    'cell.created',
    'cell.certified',
    'control.updated',
    'safety_asset.approved',
    'audit.approved',
    'firmware.approved',
    'incident.opened',
    'incident.closed',
    'vendor.approved',
    'vendor.portal_submitted',
    'waiver.approved',
    'governance.freeze_changed',
    'radar.completed',
  ];

  function getApiKey() {
    return apiKeySelect.value;
  }

  function showBanner(msg) {
    statusBanner.textContent = msg;
    statusBanner.classList.remove('hidden');
  }

  function clearNode(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function createBadge(text) {
    const span = document.createElement('span');
    span.textContent = text;
    span.className = 'badge';
    if (text === 'PASS' || text === 'APPROVED' || text === 'CERTIFIED' || text === 'IMPLEMENTED' || text === 'CLOSED') {
      span.classList.add('badge-pass');
    } else if (text === 'FROZEN' || text === 'PENDING' || text === 'IN_PROGRESS') {
      span.classList.add('badge-frozen');
    } else {
      span.classList.add('badge-blocked');
    }
    return span;
  }

  function renderTable(containerId, headers, rows) {
    const host = document.getElementById(containerId);
    if (!host) return;
    clearNode(host);
    const table = document.createElement('table');
    const thead = document.createElement('thead');
    const htr = document.createElement('tr');
    for (const h of headers) {
      const th = document.createElement('th');
      th.textContent = h;
      htr.appendChild(th);
    }
    thead.appendChild(htr);
    table.appendChild(thead);

    const tbody = document.createElement('tbody');
    if (rows.length === 0) {
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = headers.length;
      td.textContent = 'No records in current scope.';
      tr.appendChild(td);
      tbody.appendChild(tr);
    } else {
      for (const row of rows) {
        const tr = document.createElement('tr');
        for (const cell of row) {
          const td = document.createElement('td');
          if (cell instanceof Node) {
            td.appendChild(cell);
          } else {
            td.textContent = cell === null || cell === undefined ? '' : String(cell);
          }
          tr.appendChild(td);
        }
        tbody.appendChild(tr);
      }
    }
    table.appendChild(tbody);
    host.appendChild(table);
  }

  async function apiFetch(route, options = {}) {
    const headers = Object.assign({ 'X-API-Key': getApiKey() }, options.headers || {});
    if (options.body && typeof options.body === 'object') {
      headers['Content-Type'] = 'application/json';
    }
    const res = await fetch(route, {
      method: options.method || 'GET',
      headers,
      body: options.body ? JSON.stringify(options.body) : undefined,
    });
    const contentType = res.headers.get('content-type') || 'text/plain; charset=utf-8';
    const text = await res.text();
    let json = null;
    try {
      json = JSON.parse(text);
    } catch {
      json = { raw: text };
    }
    return { ok: res.ok, status: res.status, contentType, json, raw: text };
  }

  function scheduleLiveRefresh(eventName) {
    sseStatus.textContent = `SSE: Live (${eventName})`;
    if (sseRefreshTimer) clearTimeout(sseRefreshTimer);
    sseRefreshTimer = setTimeout(() => {
      loadAll();
    }, 250);
  }

  function connectSse() {
    if (eventSource) {
      eventSource.close();
      eventSource = null;
    }
    try {
      eventSource = new EventSource(`/api/events?apiKey=${encodeURIComponent(getApiKey())}`);
      eventSource.addEventListener('connected', () => {
        sseStatus.textContent = 'SSE: Live Telemetry Connected';
      });
      for (const evtName of SSE_DOMAIN_EVENTS) {
        eventSource.addEventListener(evtName, () => {
          scheduleLiveRefresh(evtName);
        });
      }
      eventSource.onerror = () => {
        sseStatus.textContent = 'SSE: Reconnecting...';
      };
    } catch {
      sseStatus.textContent = 'SSE: Offline';
    }
  }

  function renderKpis(summary) {
    const grid = document.getElementById('kpiGrid');
    clearNode(grid);
    const items = [
      ['Cells Passed Gate', `${summary.passedCells} / ${summary.totalCells}`],
      ['Open Safety Blockers', String(summary.totalBlockers)],
      ['Safety-PLC Assets', String(summary.safetyAssetCount)],
      ['Open MSA Incidents', String(summary.openIncidentCount)],
      ['10-Yr Annex IV Vault Docs', String(summary.vaultCount)],
      ['Statutory Exposure', summary.totalExposureUsd],
    ];
    for (const [label, value] of items) {
      const card = document.createElement('div');
      card.className = 'kpi-card';
      const l = document.createElement('div');
      l.className = 'kpi-label';
      l.textContent = label;
      const v = document.createElement('div');
      v.className = 'kpi-value';
      v.textContent = value;
      card.appendChild(l);
      card.appendChild(v);
      grid.appendChild(card);
    }
  }

  async function loadAll() {
    const [ov, ctrls, plcs, fws, auds, incs, vnds, vlt, logRes] = await Promise.all([
      apiFetch('/api/overview'),
      apiFetch('/api/controls'),
      apiFetch('/api/safety-assets'),
      apiFetch('/api/firmware-releases'),
      apiFetch('/api/audits'),
      apiFetch('/api/incidents'),
      apiFetch('/api/vendors'),
      apiFetch('/api/vault'),
      apiFetch('/api/audit-log'),
    ]);

    if (!ov.ok) {
      showBanner(`Auth/Load error (${ov.status}): ${ov.json.message || 'Check API key'}`);
      return;
    }

    const summary = ov.json.summary;
    activeFreeze = Boolean(summary.globalFreeze);
    freezeBtn.textContent = activeFreeze ? 'Release Plant Freeze' : 'Activate Plant Freeze';
    renderKpis(summary);

    renderTable(
      'overviewCellsTable',
      ['Cell / Fleet', 'Code', 'Notified Body', 'Region', 'Safety Tier', 'Gate', 'Controls', 'Blockers', 'Exposure'],
      (summary.cells || []).map((g) => [
        g.cellName,
        g.robotCellCode,
        g.notifiedBodyId,
        g.robotRegion,
        g.safetyTier,
        createBadge(g.status),
        `${g.controlsPassed}/${g.controlsTotal}`,
        g.blockerCount,
        g.exposure.totalExposureUsd,
      ])
    );

    if (ctrls.ok) {
      renderTable(
        'controlsTable',
        ['Cell', 'Code', 'Pillar', 'Clause', 'Non-Waivable', 'Status'],
        (ctrls.json.controls || []).map((c) => [
          c.cellId,
          c.code,
          c.pillar,
          c.clause,
          c.nonWaivable ? 'STATUTORY' : 'Waivable',
          createBadge(c.status),
        ])
      );
    }

    if (plcs.ok) {
      renderTable(
        'safetyPlcsTable',
        ['Safety-PLC ID', 'Name', 'PL / SIL', 'Fieldbus', 'STO Air-Gap', 'Log Yrs', 'IEC 62443', 'Status'],
        (plcs.json.safetyAssets || []).map((a) => [
          a.safetyPlcId,
          a.name,
          `${a.performanceLevel} / SIL ${a.silLevel}`,
          a.safetyFieldbusProtocol,
          a.stoSlsAirGapped ? 'ISOLATED' : 'EXPOSED',
          `${a.interventionLogRetentionYears}y`,
          `SL-${a.iec62443SlAchieved}`,
          createBadge(a.status),
        ])
      );
    }

    if (fws.ok) {
      renderTable(
        'firmwareTable',
        ['Type', 'Title', 'Version', 'OEM Signed', 'Check', 'Status'],
        (fws.json.firmwareReleases || []).map((f) => [
          f.recordType,
          f.title,
          f.firmwareVersion,
          f.signedByOemPki ? 'SIGNED' : 'UNSIGNED',
          f.compliance && f.compliance.compliant ? 'COMPLIANT' : 'BLOCKED',
          createBadge(f.status),
        ])
      );
    }

    if (auds.ok) {
      renderTable(
        'auditsTable',
        ['Audit Title', 'Notified Body', 'Days Ago', 'STO Red-Team', 'PFL Test', 'Status'],
        (auds.json.audits || []).map((a) => [
          a.title,
          a.notifiedBodyId,
          a.conductedWithinDays,
          a.stoBypassAttackBlocked ? 'BLOCKED' : 'VULNERABLE',
          a.pflForceTestPassed ? 'PASS' : 'FAIL',
          createBadge(a.status),
        ])
      );
    }

    if (incs.ok) {
      renderTable(
        'incidentsTable',
        ['Type', 'Title', 'Region', '24h MSA/CRA Deadline', 'Status'],
        (incs.json.incidents || []).map((i) => [
          i.incidentType,
          i.title,
          i.robotRegion,
          i.msaCra24hDeadlineAt,
          createBadge(i.status),
        ])
      );
    }

    if (vnds.ok) {
      renderTable(
        'vendorsTable',
        ['Partner Name', 'Category', 'Notified Body', 'IEC 62443', 'Status'],
        (vnds.json.vendors || []).map((v) => [
          v.name,
          v.category,
          v.notifiedBodyId,
          v.iec62443Certified ? 'YES' : 'NO',
          createBadge(v.status),
        ])
      );
    }

    if (vlt.ok) {
      renderTable(
        'vaultTable',
        ['Doc ID', 'Title', 'Artifact Type', 'KEK', 'Retention (Mo)', 'Legal Hold', 'State'],
        (vlt.json.records || []).map((r) => [
          r.id,
          r.title,
          r.artifactType,
          r.kekId,
          r.retentionMonths,
          r.legalHold ? 'HELD' : 'NONE',
          createBadge(r.shredded ? 'SHREDDED' : 'APPROVED'),
        ])
      );
    }

    const invRes = await apiFetch('/api/portal/invites');
    if (invRes.ok) {
      renderTable(
        'invitesTable',
        ['Code', 'Partner', 'Role', 'Cell', 'Expires', 'Status'],
        (invRes.json.invites || []).map((inv) => [
          inv.code,
          inv.partnerName,
          inv.partnerRole,
          inv.cellId,
          inv.expiresAt,
          createBadge(inv.status),
        ])
      );
    }

    if (logRes.ok) {
      const integ = logRes.json.integrity;
      const el = document.getElementById('auditChainStatus');
      el.textContent = `Chain Status: ${integ.valid ? 'VERIFIED INTACT' : 'BROKEN'} | Total Entries: ${integ.count} | Head Hash: ${integ.headHash || 'GENESIS'}`;
      renderTable(
        'auditLogTable',
        ['Seq', 'Timestamp', 'Action', 'Actor', 'Summary'],
        (logRes.json.entries || []).slice(0, 20).map((e) => [e.seq, e.ts, e.action, e.actorId, e.summary])
      );
    }
  }

  document.querySelectorAll('.nav-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      const target = btn.getAttribute('data-view');
      document.querySelectorAll('.view-section').forEach((sec) => {
        sec.classList.toggle('hidden', sec.id !== `view-${target}`);
      });
    });
  });

  document.querySelectorAll('[data-export]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const route = btn.getAttribute('data-export');
      const filename = btn.getAttribute('data-filename') || 'robosecforge-export.txt';
      const res = await apiFetch(route);
      exportPreview.textContent = res.raw.slice(0, 4000);
      if (res.ok) {
        lastExportBlob = new Blob([res.raw], { type: res.contentType });
        lastExportFilename = filename;
        downloadExportBtn.classList.remove('hidden');
      }
      showBanner(`Loaded export from ${route} via X-API-Key header (HTTP ${res.status})`);
    });
  });

  if (downloadExportBtn) {
    downloadExportBtn.addEventListener('click', () => {
      if (!lastExportBlob) return;
      const url = URL.createObjectURL(lastExportBlob);
      const a = document.createElement('a');
      a.href = url;
      a.download = lastExportFilename;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    });
  }

  createCellForm.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(createCellForm);
    const payload = Object.fromEntries(fd.entries());
    const res = await apiFetch('/api/cells', { method: 'POST', body: payload });
    if (res.ok) {
      showBanner(`Registered robot cell "${res.json.cell.name}" (${res.json.cell.robotCellCode})`);
      createCellForm.reset();
      await loadAll();
    } else {
      showBanner(`Cell registration failed (${res.status}): ${res.json.message}`);
    }
  });

  if (calcEnvelopeForm) {
    calcEnvelopeForm.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const fd = new FormData(calcEnvelopeForm);
      const raw = Object.fromEntries(fd.entries());
      const payload = {
        bodyRegion: raw.bodyRegion,
        contactMode: raw.contactMode,
        safetyTier: raw.safetyTier,
        robotSpeedMmSec: Number(raw.robotSpeedMmSec),
        actualSeparationMm: Number(raw.actualSeparationMm),
        measuredContactForceN: Number(raw.measuredContactForceN),
        measuredContactPressureNcm2: Number(raw.measuredContactPressureNcm2),
        safetyPlcPfhd: Number(raw.safetyPlcPfhd),
        collaborativeReducedSpeedMode: true,
      };
      const res = await apiFetch('/api/engineering/safety-envelope', { method: 'POST', body: payload });
      calcEnvelopeOutput.textContent = JSON.stringify(res.json, null, 2);
      if (res.ok) {
        showBanner(
          res.json.compliant
            ? `ISO/TS 15066 Envelope COMPLIANT (S_min=${res.json.ssm.minProtectiveSeparationMm}mm, ${res.json.functionalSafety.achievedPl})`
            : `ISO/TS 15066 Envelope VIOLATION (${res.json.errors.length} issue(s))`
        );
      } else {
        showBanner(`Calculator error (${res.status}): ${res.json.message}`);
      }
    });
  }

  radarBtn.addEventListener('click', async () => {
    const res = await apiFetch('/api/radar/run', { method: 'POST', body: {} });
    if (res.ok) {
      showBanner(`24h Posture Radar complete: ${res.json.radar.passedCells}/${res.json.radar.totalCells} PASS (RBPR1 sealed)`);
      await loadAll();
    } else {
      showBanner(`Radar error (${res.status}): ${res.json.message}`);
    }
  });

  freezeBtn.addEventListener('click', async () => {
    const res = await apiFetch('/api/governance/freeze', {
      method: 'POST',
      body: { freeze: !activeFreeze, reason: 'Operator-triggered EU 2023/1230 Plant Safety Hold' },
    });
    if (res.ok) {
      showBanner(res.json.governance.globalFreeze ? 'Global Plant Safety Freeze ACTIVATED (HTTP 423)' : 'Global Plant Safety Freeze CLEARED');
      await loadAll();
    } else {
      showBanner(`Freeze error (${res.status}): ${res.json.message}`);
    }
  });

  rotateKekBtn.addEventListener('click', async () => {
    const res = await apiFetch('/api/vault/rotate-kek', { method: 'POST', body: {} });
    if (res.ok) {
      showBanner(`Rotated Annex IV Vault KEK -> ${res.json.newKekId} (${res.json.rewrapped} DEKs rewrapped)`);
      await loadAll();
    } else {
      showBanner(`KEK rotation failed (${res.status}): ${res.json.message}`);
    }
  });

  rotateJwksBtn.addEventListener('click', async () => {
    const res = await apiFetch('/api/keys/rotate', { method: 'POST', body: {} });
    if (res.ok) {
      showBanner(`Rotated Ed25519 signing key -> ${res.json.activeKid}`);
      await loadAll();
    } else {
      showBanner(`Key rotation failed (${res.status}): ${res.json.message}`);
    }
  });

  apiKeySelect.addEventListener('change', () => {
    connectSse();
    loadAll();
  });
  refreshBtn.addEventListener('click', loadAll);

  connectSse();
  loadAll();
})();
