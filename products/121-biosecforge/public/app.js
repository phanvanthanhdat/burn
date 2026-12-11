'use strict';

(function initBioSecStudio() {
  const apiKeyInput = document.getElementById('apiKeyInput');
  const connectBtn = document.getElementById('connectBtn');
  const actorBadge = document.getElementById('actorBadge');
  const statusBanner = document.getElementById('statusBanner');

  function setStatus(msg) {
    statusBanner.textContent = msg;
  }

  async function api(method, route, body) {
    const headers = { 'X-API-Key': apiKeyInput.value.trim() };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(route, {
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

  function clearAndPopulate(containerId, items, renderItem) {
    const el = document.getElementById(containerId);
    if (!el) return;
    if (!items || items.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'row-item';
      empty.textContent = 'No records available.';
      el.replaceChildren(empty);
      return;
    }
    const nodes = items.map(renderItem);
    el.replaceChildren(...nodes);
  }

  function makeBadge(text, variant) {
    const span = document.createElement('span');
    span.className = `badge ${variant || ''}`.trim();
    span.textContent = text;
    return span;
  }

  function renderKpis(overview) {
    const grid = document.getElementById('kpiGrid');
    const metrics = [
      ['Total Facilities', String(overview.totalFacilities)],
      ['Cleared (PASS)', String(overview.facilitiesPassed)],
      ['Blocked / Frozen', `${overview.facilitiesBlocked} / ${overview.facilitiesFrozen}`],
      ['BSL Suites Active', String(overview.totalContainmentSuites)],
      ['Open Form 3 Incidents', String(overview.openIncidents)],
      ['Est. Financial Exposure', overview.totalExposureFormatted],
    ];
    const cards = metrics.map(([label, value]) => {
      const c = document.createElement('div');
      c.className = 'kpi-card';
      const l = document.createElement('div');
      l.className = 'kpi-label';
      l.textContent = label;
      const v = document.createElement('div');
      v.className = 'kpi-value';
      v.textContent = value;
      c.append(l, v);
      return c;
    });
    grid.replaceChildren(...cards);
  }

  async function refreshAll() {
    try {
      const whoami = await api('GET', '/api/auth/whoami');
      actorBadge.textContent = `${whoami.role} (${whoami.regionScope})`;

      const [overview, facilities, controls, labOtAssets, audits, dnaPatches, incidents, vault, vendors, waivers, freezes, auditLog] =
        await Promise.all([
          api('GET', '/api/overview'),
          api('GET', '/api/facilities'),
          api('GET', '/api/controls'),
          api('GET', '/api/lab-ot-assets'),
          api('GET', '/api/audits'),
          api('GET', '/api/dna-patches'),
          api('GET', '/api/incidents'),
          api('GET', '/api/vault'),
          api('GET', '/api/vendors'),
          api('GET', '/api/waivers'),
          api('GET', '/api/governance/freezes'),
          api('GET', '/api/audit-log'),
        ]);

      renderKpis(overview);

      clearAndPopulate('overviewGatesList', overview.facilityGates, (g) => {
        const row = document.createElement('div');
        row.className = 'row-item';
        const info = document.createElement('div');
        info.textContent = `${g.facilityName} [${g.fsapEntityId} / ${g.primaryPathogenTaxId}] — Controls ${g.controlsVerified}/${g.controlsTotal} — Exposure ${g.exposure.totalExposureFormatted}`;
        const variant =
          g.decision === 'PASS' ? 'badge-pass' : g.decision === 'FROZEN' ? 'badge-frozen' : 'badge-blocked';
        row.append(info, makeBadge(g.decision, variant));
        return row;
      });

      clearAndPopulate('facilitiesList', facilities.facilities, (f) => {
        const row = document.createElement('div');
        row.className = 'row-item';
        const info = document.createElement('div');
        info.textContent = `${f.id} | ${f.name} | ${f.fsapEntityId} | ${f.cliaIsoLabId} | ${f.bioRegion}`;
        row.append(info, makeBadge(f.gate.decision, f.gate.decision === 'PASS' ? 'badge-pass' : 'badge-blocked'));
        return row;
      });

      clearAndPopulate('controlsList', controls.controls.slice(0, 24), (c) => {
        const row = document.createElement('div');
        row.className = 'row-item';
        const info = document.createElement('div');
        info.textContent = `[${c.facilityId}] ${c.code} (${c.pillar}): ${c.title}`;
        row.append(info, makeBadge(c.status, c.status === 'VERIFIED' ? 'badge-pass' : 'badge-blocked'));
        return row;
      });

      clearAndPopulate('labOtAssetsList', labOtAssets.labOtAssets, (a) => {
        const row = document.createElement('div');
        row.className = 'row-item';
        const info = document.createElement('div');
        info.textContent = `${a.id} | ${a.name} (${a.assetClass}) | Dual-Custody: ${a.dualCustodyBiometricEnforced ? 'YES' : 'NO'} | Air-Gap: ${a.otAirGapSegmented ? 'YES' : 'NO'}`;
        row.append(info, makeBadge(a.approvalStatus, a.approvalStatus === 'APPROVED' ? 'badge-pass' : 'badge-blocked'));
        return row;
      });

      clearAndPopulate('auditsList', audits.audits, (a) => {
        const row = document.createElement('div');
        row.className = 'row-item';
        const info = document.createElement('div');
        info.textContent = `${a.id} | ${a.stage} — ${a.title} (Vial Discrepancies: ${a.unreconciledVialDiscrepancies}, Unvetted SRA: ${a.unscreenedSraPersonnel})`;
        row.append(info, makeBadge(a.approvalStatus, a.approvalStatus === 'APPROVED' ? 'badge-pass' : 'badge-blocked'));
        return row;
      });

      clearAndPopulate('dnaPatchesList', dnaPatches.dnaPatches, (m) => {
        const row = document.createElement('div');
        row.className = 'row-item';
        const info = document.createElement('div');
        info.textContent = `${m.id} | ${m.kind} — ${m.title} (${m.kind === 'LAB_OT_KEV_PATCH' ? m.patchStatus : `${m.sequenceLengthNt} nt`})`;
        row.append(info, makeBadge(m.approvalStatus, m.approvalStatus === 'APPROVED' ? 'badge-pass' : 'badge-blocked'));
        return row;
      });

      clearAndPopulate('incidentsList', incidents.incidents, (i) => {
        const row = document.createElement('div');
        row.className = 'row-item';
        const info = document.createElement('div');
        info.textContent = `${i.id} | ${i.notificationTier} (${i.severity}) — ${i.summary}`;
        row.append(info, makeBadge(i.status, i.status === 'CLOSED' ? 'badge-pass' : 'badge-blocked'));
        return row;
      });

      clearAndPopulate('vaultList', vault.records, (r) => {
        const row = document.createElement('div');
        row.className = 'row-item';
        const info = document.createElement('div');
        info.textContent = `${r.id} | ${r.title} | KEK: ${r.kekId} | Legal Hold: ${r.legalHold ? 'YES' : 'NO'}`;
        row.append(info, makeBadge(r.shredded ? 'SHREDDED' : 'ENCRYPTED', r.shredded ? 'badge-blocked' : 'badge-pass'));
        return row;
      });

      clearAndPopulate('vendorsList', vendors.vendors, (v) => {
        const row = document.createElement('div');
        row.className = 'row-item';
        const info = document.createElement('div');
        info.textContent = `${v.id} | ${v.vendorName} | HHS DNA Screening: ${v.hhsScreeningCompliant ? 'YES' : 'NO'}`;
        row.append(info, makeBadge(v.status, v.status === 'APPROVED' ? 'badge-pass' : 'badge-blocked'));
        return row;
      });

      clearAndPopulate('waiversList', waivers.waivers, (w) => {
        const row = document.createElement('div');
        row.className = 'row-item';
        row.textContent = `${w.id} | Ref: ${w.waivedRef} | Status: ${w.status} | Expires: ${w.expiresAt}`;
        return row;
      });

      clearAndPopulate('freezesList', freezes.freezes, (f) => {
        const row = document.createElement('div');
        row.className = 'row-item';
        row.textContent = `${f.id} | Target: ${f.facilityId} | Active: ${f.active} | ${f.reason}`;
        return row;
      });

      clearAndPopulate('auditLogList', auditLog.entries.slice(0, 20), (e) => {
        const row = document.createElement('div');
        row.className = 'row-item';
        row.textContent = `#${e.seq} [${e.action}] ${e.summary} (${e.hash.slice(0, 12)}...)`;
        return row;
      });

      if (whoami.role === 'RESPONSIBLE_OFFICIAL' || whoami.role === 'BIOSAFETY_OFFICER' || whoami.role === 'ADMIN') {
        const invites = await api('GET', '/api/portal/invites');
        clearAndPopulate('invitesList', invites.invites, (inv) => {
          const row = document.createElement('div');
          row.className = 'row-item';
          row.textContent = `${inv.code} | ${inv.partnerName} (${inv.partnerType}) | Facility: ${inv.facilityId} | ${inv.status}`;
          return row;
        });
      }

      if (whoami.role === 'RESPONSIBLE_OFFICIAL' || whoami.role === 'ADMIN') {
        const wh = await api('GET', '/api/webhooks');
        clearAndPopulate('webhooksList', wh.webhooks, (h) => {
          const row = document.createElement('div');
          row.className = 'row-item';
          row.textContent = `${h.id} | ${h.name} -> ${h.url}`;
          return row;
        });
      }

      setStatus(`Connected as ${whoami.name} — SHA-256 Audit Chain: ${auditLog.verification.valid ? 'VALID' : 'BROKEN'} (${auditLog.verification.count} entries)`);
    } catch (err) {
      setStatus(`Error: ${err.message}`);
    }
  }

  document.querySelectorAll('.nav-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));
      document.querySelectorAll('.view').forEach((v) => v.classList.remove('active'));
      btn.classList.add('active');
      const target = document.getElementById(`view-${btn.dataset.view}`);
      if (target) target.classList.add('active');
    });
  });

  connectBtn.addEventListener('click', refreshAll);
  document.getElementById('refreshAllBtn').addEventListener('click', refreshAll);

  document.getElementById('runRadarBtn').addEventListener('click', async () => {
    try {
      const r = await api('POST', '/api/radar/run', { force: true });
      setStatus(`Signed Biorisk Posture Radar (BSPR1) complete: ${r.alertsCount} alerts, exposure ${r.totalExposureFormatted}`);
      await refreshAll();
    } catch (err) {
      setStatus(`Radar error: ${err.message}`);
    }
  });

  document.getElementById('rotateKekBtn').addEventListener('click', async () => {
    try {
      const r = await api('POST', '/api/vault/rotate-kek', {});
      setStatus(`Biorisk Vault KEK rotated to ${r.newKekId} (${r.rewrapped} DEKs rewrapped)`);
      await refreshAll();
    } catch (err) {
      setStatus(`KEK rotate error: ${err.message}`);
    }
  });

  document.getElementById('rotateJwksBtn').addEventListener('click', async () => {
    try {
      const r = await api('POST', '/api/keys/rotate', {});
      setStatus(`Ed25519 JWKS rotated to active kid ${r.activeKid}`);
      await refreshAll();
    } catch (err) {
      setStatus(`JWKS rotate error: ${err.message}`);
    }
  });

  async function downloadCsv(route, filename) {
    try {
      const csv = await api('GET', route);
      const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      setStatus(`Exported ${filename}`);
    } catch (err) {
      setStatus(`Export error: ${err.message}`);
    }
  }

  document.getElementById('exportLabOtCsvBtn').addEventListener('click', () => {
    downloadCsv('/api/exports/lab-ot-assets.csv', 'biosecforge-lab-ot-assets.csv');
  });

  document.getElementById('exportIncCsvBtn').addEventListener('click', () => {
    downloadCsv('/api/exports/incidents.csv', 'biosecforge-incidents.csv');
  });

  document.getElementById('createFacilityForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      await api('POST', '/api/facilities', Object.fromEntries(fd.entries()));
      ev.target.reset();
      setStatus('Registered new biosecurity facility with 12 baseline FSAP / ISO 35001 controls.');
      await refreshAll();
    } catch (err) {
      setStatus(`Create facility error: ${err.message}`);
    }
  });

  document.getElementById('createLabOtForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      await api('POST', '/api/lab-ot-assets', {
        ...Object.fromEntries(fd.entries()),
        tier1AgentAsset: true,
        dualCustodyBiometricEnforced: true,
        otAirGapSegmented: true,
        outboundTelemetryBlocked: true,
        mfaEnforced: true,
        plcRunSwitchLocked: true,
        usbPortsLocked: true,
      });
      ev.target.reset();
      setStatus('Registered lab OT / containment asset (pending dual-control RO approval).');
      await refreshAll();
    } catch (err) {
      setStatus(`Register lab OT asset error: ${err.message}`);
    }
  });

  document.getElementById('createIncidentForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      await api('POST', '/api/incidents', Object.fromEntries(fd.entries()));
      ev.target.reset();
      setStatus('Logged biosecurity incident.');
      await refreshAll();
    } catch (err) {
      setStatus(`Incident error: ${err.message}`);
    }
  });

  document.getElementById('storeVaultForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      await api('POST', '/api/vault', Object.fromEntries(fd.entries()));
      ev.target.reset();
      setStatus('Encrypted biorisk security document in 10-year AES-256-GCM vault.');
      await refreshAll();
    } catch (err) {
      setStatus(`Vault error: ${err.message}`);
    }
  });

  refreshAll();
})();
