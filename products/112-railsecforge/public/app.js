'use strict';

(function () {
  const apiKeyInput = document.getElementById('apiKeyInput');
  const toastEl = document.getElementById('toast');
  const sseStatusEl = document.getElementById('sseStatus');
  let sseSource = null;

  function showToast(msg) {
    toastEl.textContent = msg;
    toastEl.classList.remove('hidden');
    setTimeout(() => {
      toastEl.classList.add('hidden');
    }, 5000);
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function createPill(status) {
    const s = String(status || '').toUpperCase();
    let cls = 'pill pill-blocked';
    if (
      s === 'PASS' ||
      s === 'VERIFIED' ||
      s === 'APPROVED' ||
      s === 'ISA_CERTIFIED' ||
      s === 'CLOSED' ||
      s === 'MITIGATED'
    ) {
      cls = 'pill pill-pass';
    } else if (
      s === 'FROZEN' ||
      s === 'IN_PROGRESS' ||
      s === 'PENDING_ISA' ||
      s === 'PENDING_APPROVAL' ||
      s === 'DEFERRED_POSSESSION_WINDOW'
    ) {
      cls = 'pill pill-frozen';
    }
    return el('span', cls, s);
  }

  async function api(method, path, body) {
    const res = await fetch(path, {
      method,
      headers: {
        'X-API-Key': apiKeyInput.value.trim(),
        ...(body ? { 'Content-Type': 'application/json' } : {}),
      },
      body: body ? JSON.stringify(body) : undefined,
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  async function downloadIsaCase(sucId) {
    try {
      const pack = await api('GET', `/api/sucs/${encodeURIComponent(sucId)}/isa-case`);
      const blob = new Blob([JSON.stringify(pack, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${sucId}-ts50701-isa-security-case.json`;
      a.click();
      URL.revokeObjectURL(url);
      showToast(`Exported CENELEC TS 50701 ISA Security Case for ${sucId}`);
    } catch (err) {
      showToast(`Export failed: ${err.message}`);
    }
  }

  function connectSse() {
    if (sseSource) sseSource.close();
    const key = encodeURIComponent(apiKeyInput.value.trim());
    sseSource = new EventSource(`/api/events?apiKey=${key}`);
    sseSource.addEventListener('connected', () => {
      sseStatusEl.textContent = 'SSE: Live';
      sseStatusEl.className = 'pill pill-pass';
    });
    sseSource.onerror = () => {
      sseStatusEl.textContent = 'SSE: Reconnecting';
      sseStatusEl.className = 'pill pill-frozen';
    };
  }

  async function refreshAll() {
    try {
      const [overview, controls, zones, releases, maintenance, incidents, vault, audit] = await Promise.all([
        api('GET', '/api/overview'),
        api('GET', '/api/controls'),
        api('GET', '/api/zones'),
        api('GET', '/api/releases'),
        api('GET', '/api/maintenance'),
        api('GET', '/api/incidents'),
        api('GET', '/api/vault'),
        api('GET', '/api/audit'),
      ]);

      // KPIs
      const kpiItems = [
        ['Railway SuCs in Scope', overview.totalSucs],
        ['ISA Service Gate PASS', overview.sucsPassed],
        ['Blocked / Frozen', `${overview.sucsBlocked} / ${overview.sucsFrozen}`],
        ['IEC 62443 Zones Tracked', overview.totalZones],
        ['Open 24h CSIRT Incidents', overview.openIncidents],
        ['Closure + NIS2 Exposure', overview.totalExposureFormatted],
      ];
      const kpiNodes = kpiItems.map(([label, val]) => {
        const card = el('div', 'card');
        card.append(el('div', 'kpi-label', label), el('div', 'kpi-value', val));
        return card;
      });
      document.getElementById('kpiGrid').replaceChildren(...kpiNodes);

      // Corridor Gates
      const gateRows = (overview.corridorGates || []).map((g) => {
        const tr = el('tr');
        const tdName = el('td');
        tdName.append(el('strong', '', g.sucName), el('div', 'mono subtext', g.sucId));
        const tdIds = el('td', 'mono');
        tdIds.append(el('div', '', g.uicEvn), el('div', 'subtext', g.rinfCorridorId));
        const tdBody = el('td', '', `${g.assessorBody} / ${g.nationalAuthority}`);
        const tdSil = el('td');
        tdSil.append(el('span', 'pill pill-info', `${g.safetyIntegrityLevel} / SL-T ${g.targetSlT}`));
        const tdGate = el('td');
        tdGate.append(createPill(g.decision));
        const tdCtrl = el('td', '', `${g.controlsVerified}/${g.controlsTotal} (${g.controlScorePct}%)`);
        const tdExp = el('td', 'mono', g.exposure.totalExposureFormatted);
        const tdAct = el('td');
        const btn = el('button', 'secondary', 'ISA JSON');
        btn.type = 'button';
        btn.addEventListener('click', () => downloadIsaCase(g.sucId));
        tdAct.append(btn);
        tr.append(tdName, tdIds, tdBody, tdSil, tdGate, tdCtrl, tdExp, tdAct);
        return tr;
      });
      document.getElementById('corridorGatesBody').replaceChildren(...gateRows);

      // Controls
      const ctrlRows = (controls.controls || []).map((c) => {
        const tr = el('tr');
        const tdSt = el('td');
        tdSt.append(createPill(c.status));
        tr.append(
          el('td', 'mono', c.sucId),
          el('td', 'mono', c.code),
          el('td', '', c.pillar),
          el('td', '', c.title),
          tdSt
        );
        return tr;
      });
      document.getElementById('controlsBody').replaceChildren(...ctrlRows);

      // Zones
      const zoneRows = (zones.zones || []).map((z) => {
        const tr = el('tr');
        const tdZ = el('td');
        tdZ.append(el('strong', '', z.name), el('div', 'mono subtext', z.zoneType));
        const tdSt = el('td');
        tdSt.append(createPill(z.approvalStatus));
        tr.append(
          tdZ,
          el('td', 'mono', z.sucId),
          el('td', '', z.supplierName),
          el('td', 'mono', z.safetyIntegrityLevel),
          el('td', 'mono', `SL-A ${z.evaluation.achievedSlA} / SL-T ${z.evaluation.targetSlT}`),
          el(
            'td',
            'mono',
            `${z.evaluation.frImplemented}/${z.evaluation.requiredFr} FR | ${z.en50159Cat3Crypto ? 'EN50159' : 'Open'}`
          ),
          tdSt
        );
        return tr;
      });
      document.getElementById('zonesBody').replaceChildren(...zoneRows);

      // ISA Releases
      const relRows = (releases.releases || []).map((r) => {
        const tr = el('tr');
        const tdStage = el('td');
        tdStage.append(el('span', 'pill pill-info', r.stage));
        const tdSt = el('td');
        tdSt.append(createPill(r.status));
        tr.append(
          tdStage,
          el('td', '', r.title),
          el('td', 'mono', r.softwareVersion),
          el('td', 'mono', r.criticalFindingsCount),
          el('td', '', r.safetyCyberIndependenceVerified ? 'Verified' : 'Pending'),
          tdSt
        );
        return tr;
      });
      document.getElementById('releasesBody').replaceChildren(...relRows);

      // Maintenance & OT Patches
      const maintRows = (maintenance.maintenanceItems || []).map((m) => {
        const tr = el('tr');
        const tdKind = el('td');
        tdKind.append(el('span', 'pill pill-info', m.kind));
        const tdSt = el('td');
        tdSt.append(createPill(m.status));
        const info =
          m.kind === 'RAIL_OT_PATCH'
            ? `${m.severity} SLA`
            : m.safetyInterlockIsolated
              ? 'OCC Auth + Track Isolated'
              : 'Unverified';
        tr.append(
          el('td', 'mono', m.id),
          tdKind,
          el('td', 'mono', m.sucId),
          el('td', '', m.cveId || m.supplierName),
          el('td', '', info),
          tdSt
        );
        return tr;
      });
      document.getElementById('maintenanceBody').replaceChildren(...maintRows);

      // Incidents
      const incRows = (incidents.incidents || []).map((i) => {
        const tr = el('tr');
        const tdSev = el('td');
        tdSev.append(createPill(i.severity));
        const tdSt = el('td');
        tdSt.append(createPill(i.status));
        tr.append(
          el('td', 'mono', i.id),
          el('td', 'mono', i.sucId),
          el('td', '', i.category),
          tdSev,
          el('td', 'mono', i.nis2CsirtNotifiedAt ? 'Notified' : `${i.evaluation.csirtHoursRemaining}h left`),
          el('td', '', i.degradedModeFallbackActive ? 'Active' : 'N/A'),
          tdSt
        );
        return tr;
      });
      document.getElementById('incidentsBody').replaceChildren(...incRows);

      // Vault
      const vaultRows = (vault.records || []).map((v) => {
        const tr = el('tr');
        const tdHold = el('td');
        if (v.legalHold) tdHold.append(createPill('FROZEN'));
        else tdHold.textContent = 'Standard 15-Yr';
        tr.append(
          el('td', 'mono', v.id),
          el('td', 'mono', v.sucId),
          el('td', '', v.assessorBody),
          el('td', '', v.title),
          el('td', 'mono', String(v.retentionUntil).slice(0, 10)),
          tdHold
        );
        return tr;
      });
      document.getElementById('vaultBody').replaceChildren(...vaultRows);

      // Audit Ledger
      document.getElementById('auditSummary').textContent = `Audit Chain: ${
        audit.verification.valid ? 'VALID' : 'BROKEN'
      } | Entries: ${audit.verification.count} | Head SHA-256: ${String(audit.verification.headHash || '').slice(0, 24)}...`;

      const auditRows = (audit.entries || []).slice(0, 30).map((a) => {
        const tr = el('tr');
        tr.append(
          el('td', 'mono', `#${a.seq}`),
          el('td', 'mono', a.action),
          el('td', '', `${a.actorId} (${a.actorRole})`),
          el('td', '', a.assessorScope),
          el('td', '', a.summary)
        );
        return tr;
      });
      document.getElementById('auditBody').replaceChildren(...auditRows);
    } catch (err) {
      showToast(`Error: ${err.message}`);
    }
  }

  document.querySelectorAll('.nav-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));
      document.querySelectorAll('.view').forEach((v) => v.classList.remove('active'));
      btn.classList.add('active');
      document.getElementById(`view-${btn.dataset.view}`).classList.add('active');
    });
  });

  document.getElementById('btnRefresh').addEventListener('click', () => {
    connectSse();
    refreshAll();
  });

  document.getElementById('btnRunRadar').addEventListener('click', async () => {
    try {
      const r = await api('POST', '/api/radar/run', {});
      showToast(
        `Corridor Posture Radar RSPR1 signed: ${r.sucsPassed}/${r.totalSucs} PASS, Exposure ${r.totalExposureFormatted}`
      );
      refreshAll();
    } catch (err) {
      showToast(`Radar failed: ${err.message}`);
    }
  });

  document.getElementById('sucForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      const payload = Object.fromEntries(fd.entries());
      payload.dailyClosureEur = Number(payload.dailyClosureEur);
      const res = await api('POST', '/api/sucs', payload);
      showToast(`Registered ${res.suc.name} (${res.suc.uicEvn}) as ${res.suc.complianceTier}`);
      e.target.reset();
      refreshAll();
    } catch (err) {
      showToast(`Registration rejected: ${err.message}`);
    }
  });

  connectSse();
  refreshAll();
})();
