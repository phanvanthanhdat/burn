'use strict';

(function initSpaceSecForgeStudio() {
  let apiKey = document.getElementById('apiKeyInput').value.trim();
  let sseSource = null;
  let freezeActive = false;

  const viewTitles = {
    overview: 'Constellation Command Overview',
    missions: 'Space Missions & Mandatory SPD-5 / CCSDS Controls',
    assets: 'Spacecraft TT&C, MOC SDLS Assets & Audits',
    uplinks: 'Signed Flight Software (FSW) & RF Uplink Packages',
    incidents: '4h / 24h Space-ISAC & EU NIS2 Orbital Incidents',
    vendors: 'Bus-OEM / GSaaS Vendors, Waivers & Regulator Portal',
    vault: '15-Year AES-256-GCM Orbital Vault & Audit Chain',
  };

  function setStatus(msg) {
    const el = document.getElementById('statusLine');
    if (el) el.textContent = msg;
  }

  async function apiFetch(path, options = {}) {
    const headers = Object.assign({ 'X-API-Key': apiKey }, options.headers || {});
    if (options.body && !headers['Content-Type']) {
      headers['Content-Type'] = 'application/json';
    }
    const res = await fetch(path, Object.assign({}, options, { headers }));
    const data = await res.json();
    if (!res.ok) {
      throw new Error((data && data.error && data.error.message) || `HTTP ${res.status}`);
    }
    return data;
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function makeBadge(text) {
    const upper = String(text || '').toUpperCase();
    let cls = 'badge';
    if (upper === 'PASS' || upper === 'APPROVED' || upper === 'CLOSED' || upper === 'ACTIVE') cls += ' pass';
    else if (upper === 'FROZEN' || upper === 'PENDING_REVIEW' || upper === 'PENDING_APPROVAL') cls += ' frozen';
    else cls += ' blocked';
    return el('span', cls, upper);
  }

  function renderTable(container, headers, rows) {
    const table = el('table', 'data-table');
    const thead = el('thead');
    const trHead = el('tr');
    for (const h of headers) trHead.appendChild(el('th', null, h));
    thead.appendChild(trHead);
    table.appendChild(thead);

    const tbody = el('tbody');
    if (rows.length === 0) {
      const trEmpty = el('tr');
      const td = el('td', 'muted', 'No records available.');
      td.colSpan = headers.length;
      trEmpty.appendChild(td);
      tbody.appendChild(trEmpty);
    } else {
      for (const cells of rows) {
        const tr = el('tr');
        for (const c of cells) {
          const td = el('td');
          if (c instanceof Node) td.appendChild(c);
          else td.textContent = String(c == null ? '' : c);
          tr.appendChild(td);
        }
        tbody.appendChild(tr);
      }
    }
    table.appendChild(tbody);
    container.replaceChildren(table);
  }

  function connectSse() {
    if (sseSource) sseSource.close();
    sseSource = new EventSource(`/api/events?apiKey=${encodeURIComponent(apiKey)}`);
    const feed = document.getElementById('sseFeed');
    const pushMsg = (label) => {
      const li = el('li', null, `[${new Date().toLocaleTimeString()}] ${label}`);
      feed.prepend(li);
      while (feed.children.length > 20) feed.lastChild.remove();
    };
    sseSource.addEventListener('connected', () => pushMsg('Connected to live orbital compliance stream'));
    sseSource.addEventListener('mission.created', (e) => pushMsg(`Mission created: ${e.data}`));
    sseSource.addEventListener('governance.freeze_changed', (e) => pushMsg(`RF freeze state updated: ${e.data}`));
    sseSource.addEventListener('radar.completed', (e) => pushMsg(`Constellation Radar SPPR1 sealed: ${e.data}`));
    sseSource.addEventListener('incident.opened', (e) => pushMsg(`Orbital incident logged: ${e.data}`));
  }

  async function refreshAll() {
    try {
      const [me, overview, missionsRes, assetsRes, auditsRes, uplinksRes, incidentsRes, vendorsRes, waiversRes, invitesRes, vaultRes, auditLogRes] =
        await Promise.all([
          apiFetch('/api/auth/me'),
          apiFetch('/api/overview'),
          apiFetch('/api/missions'),
          apiFetch('/api/space-assets'),
          apiFetch('/api/audits'),
          apiFetch('/api/uplinks'),
          apiFetch('/api/incidents'),
          apiFetch('/api/vendors'),
          apiFetch('/api/waivers'),
          apiFetch('/api/portal/invites').catch(() => ({ invites: [] })),
          apiFetch('/api/vault'),
          apiFetch('/api/audit-log'),
        ]);

      document.getElementById('actorBadge').textContent = `${me.name} (${me.role} / ${me.jurisdictionScope})`;
      freezeActive = Boolean(overview.globalFreeze && overview.globalFreeze.active);

      const kpiGrid = document.getElementById('kpiGrid');
      const kpis = [
        ['Missions / Spacecraft', `${overview.totalMissions} / ${overview.totalSpacecraft}`],
        ['RF Cleared (PASS)', String(overview.clearedMissions)],
        ['Blocked / Frozen', `${overview.blockedMissions} / ${overview.frozenMissions}`],
        ['Open / Overdue Incidents', `${overview.openIncidents} / ${overview.overdueIncidents}`],
        ['Total Exposure (USD)', `$${Number(overview.financialExposure.totalExposureUsd).toLocaleString()}`],
      ];
      kpiGrid.replaceChildren(
        ...kpis.map(([label, val]) => {
          const card = el('div', 'kpi-card');
          card.appendChild(el('div', 'kpi-label', label));
          card.appendChild(el('div', 'kpi-val', val));
          return card;
        })
      );

      renderTable(
        document.getElementById('overviewMissions'),
        ['Mission', 'Jurisdiction', 'Decision', 'Score', 'Blockers', 'Exposure (USD)'],
        (overview.missions || []).map((g) => [
          g.missionName,
          g.jurisdiction,
          makeBadge(g.decision),
          `${g.readinessScore}/100`,
          String(g.blockerCount),
          `$${Number(g.exposure.totalExposureUsd).toLocaleString()}`,
        ])
      );

      renderTable(
        document.getElementById('missionsList'),
        ['ID', 'Mission', 'NORAD / COSPAR', 'Filing', 'Regime', 'Gate'],
        (missionsRes.missions || []).map((m) => [
          m.id,
          m.name,
          `${m.noradCatId} / ${m.cosparId}`,
          m.spaceFilingId,
          m.orbitalRegime,
          makeBadge(m.gate ? m.gate.decision : 'UNKNOWN'),
        ])
      );

      renderTable(
        document.getElementById('assetsList'),
        ['Asset', 'Mission', 'Segment', 'Crypto Suite', 'Auth TC', 'Status'],
        (assetsRes.spaceAssets || []).map((a) => [
          a.name,
          a.missionId,
          a.segmentType,
          a.cryptoSuite,
          a.sdlsAuthenticatedTc ? 'YES' : 'NO',
          makeBadge(a.status),
        ])
      );

      renderTable(
        document.getElementById('auditsList'),
        ['Audit Title', 'Mission', 'Framework', 'Unauth TC', 'SDLS %', 'Status'],
        (auditsRes.audits || []).map((a) => [
          a.title,
          a.missionId,
          a.auditFramework,
          String(a.unauthenticatedTcPaths),
          `${a.sdlsKeyCoveragePct}%`,
          makeBadge(a.status),
        ])
      );

      renderTable(
        document.getElementById('uplinksList'),
        ['Package', 'Mission', 'Type', 'Rollback', 'HIL Sim', 'Status'],
        (uplinksRes.uplinkPackages || []).map((u) => [
          u.title,
          u.missionId,
          u.packageType,
          u.dualPartitionRollbackReady ? 'YES' : 'NO',
          u.hardwareInLoopSimPassed ? 'PASS' : 'NO',
          makeBadge(u.status),
        ])
      );

      renderTable(
        document.getElementById('incidentsList'),
        ['Incident', 'Mission', 'Severity', 'SLA Deadline', 'Overdue', 'Status'],
        (incidentsRes.incidents || []).map((i) => [
          i.title,
          i.missionId,
          i.severity,
          i.clock ? i.clock.deadlineAt : '',
          i.clock && i.clock.isOverdue ? 'OVERDUE' : 'WITHIN_SLA',
          makeBadge(i.status),
        ])
      );

      renderTable(
        document.getElementById('vendorsList'),
        ['Vendor', 'Mission', 'Type', 'SBOM', 'SDLS', 'Status'],
        (vendorsRes.vendors || []).map((v) => [
          v.name,
          v.missionId,
          v.vendorType,
          v.sbomProvided ? 'YES' : 'NO',
          v.sdlsComplianceAttested ? 'YES' : 'NO',
          makeBadge(v.status),
        ])
      );

      renderTable(
        document.getElementById('waiversList'),
        ['Waiver ID', 'Mission', 'Control', 'Expires', 'Status'],
        (waiversRes.waivers || []).map((w) => [w.id, w.missionId, w.controlCode, w.expiresAt, makeBadge(w.status)])
      );

      renderTable(
        document.getElementById('invitesList'),
        ['Invite Code', 'Mission', 'Recipient', 'Role', 'Status'],
        (invitesRes.invites || []).map((inv) => [inv.inviteCode, inv.missionId, inv.recipientName, inv.recipientRole, makeBadge(inv.status)])
      );

      renderTable(
        document.getElementById('vaultList'),
        ['Doc ID', 'Title', 'Mission', 'Retention (Mo)', 'Legal Hold', 'Shredded'],
        (vaultRes.records || []).map((r) => [
          r.id,
          r.title,
          r.missionId,
          String(r.retentionMonths),
          r.legalHold ? 'HELD' : 'NO',
          r.shredded ? 'SHREDDED' : 'ENCRYPTED',
        ])
      );

      document.getElementById('auditSummary').textContent = `Chain Valid: ${auditLogRes.integrity.valid} | Entries: ${auditLogRes.integrity.count} | Head: ${auditLogRes.integrity.headHash}`;
      renderTable(
        document.getElementById('auditLogList'),
        ['Seq', 'Timestamp', 'Action', 'Actor', 'Summary'],
        (auditLogRes.entries || []).slice(0, 25).map((e) => [String(e.seq), e.ts, e.action, e.actorId, e.summary])
      );

      setStatus(`Telemetry synced (${new Date().toLocaleTimeString()})`);
    } catch (err) {
      setStatus(`Error: ${err.message}`);
    }
  }

  document.getElementById('mainNav').addEventListener('click', (evt) => {
    const btn = evt.target.closest('button[data-view]');
    if (!btn) return;
    const target = btn.getAttribute('data-view');
    document.querySelectorAll('.nav-item').forEach((n) => n.classList.toggle('active', n === btn));
    document.querySelectorAll('.view').forEach((v) => v.classList.toggle('active', v.id === `view-${target}`));
    document.getElementById('viewTitle').textContent = viewTitles[target] || 'SpaceSecForge';
  });

  document.getElementById('connectBtn').addEventListener('click', () => {
    apiKey = document.getElementById('apiKeyInput').value.trim();
    connectSse();
    refreshAll();
  });

  document.getElementById('refreshBtn').addEventListener('click', () => refreshAll());

  document.getElementById('runRadarBtn').addEventListener('click', async () => {
    try {
      await apiFetch('/api/radar/run', { method: 'POST', body: JSON.stringify({ force: true }) });
      setStatus('Signed Constellation Posture Radar (SPPR1) completed');
      refreshAll();
    } catch (err) {
      setStatus(`Radar error: ${err.message}`);
    }
  });

  document.getElementById('toggleFreezeBtn').addEventListener('click', async () => {
    try {
      await apiFetch('/api/governance/freeze', {
        method: 'POST',
        body: JSON.stringify({ active: !freezeActive, reason: 'Operator Command Studio RF Freeze Toggle' }),
      });
      refreshAll();
    } catch (err) {
      setStatus(`Freeze toggle error: ${err.message}`);
    }
  });

  document.getElementById('createMissionForm').addEventListener('submit', async (evt) => {
    evt.preventDefault();
    const fd = new FormData(evt.target);
    try {
      await apiFetch('/api/missions', {
        method: 'POST',
        body: JSON.stringify({
          name: fd.get('name'),
          operatorName: fd.get('operatorName'),
          noradCatId: fd.get('noradCatId'),
          cosparId: fd.get('cosparId'),
          spaceFilingId: fd.get('spaceFilingId'),
          jurisdiction: fd.get('jurisdiction'),
          orbitalRegime: fd.get('orbitalRegime'),
          spacecraftCount: Number(fd.get('spacecraftCount') || 1),
        }),
      });
      evt.target.reset();
      refreshAll();
    } catch (err) {
      setStatus(`Mission registration failed: ${err.message}`);
    }
  });

  document.getElementById('createIncidentForm').addEventListener('submit', async (evt) => {
    evt.preventDefault();
    const fd = new FormData(evt.target);
    try {
      await apiFetch('/api/incidents', {
        method: 'POST',
        body: JSON.stringify({
          missionId: fd.get('missionId'),
          title: fd.get('title'),
          severity: fd.get('severity'),
          summary: fd.get('summary'),
        }),
      });
      evt.target.reset();
      refreshAll();
    } catch (err) {
      setStatus(`Incident log failed: ${err.message}`);
    }
  });

  connectSse();
  refreshAll();
})();
