'use strict';

(() => {
  const qs = (sel) => document.querySelector(sel);
  const qsa = (sel) => Array.from(document.querySelectorAll(sel));

  let cachedFacilities = [];
  let cachedGovernance = null;
  let toastTimer = null;

  function showToast(msg) {
    const el = qs('#toast');
    if (!el) return;
    el.textContent = String(msg);
    el.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove('show'), 3600);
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

  function buildTable(headers, rows) {
    const table = document.createElement('table');
    const thead = document.createElement('thead');
    const trH = document.createElement('tr');
    headers.forEach((h) => trH.appendChild(createEl('th', h)));
    thead.appendChild(trH);
    table.appendChild(thead);

    const tbody = document.createElement('tbody');
    if (rows.length === 0) {
      const tr = document.createElement('tr');
      const td = createEl('td', 'No records available');
      td.colSpan = headers.length;
      tr.appendChild(td);
      tbody.appendChild(tr);
    } else {
      rows.forEach((cols) => {
        const tr = document.createElement('tr');
        cols.forEach((cell) => {
          const td = document.createElement('td');
          if (cell instanceof Node) {
            td.appendChild(cell);
          } else {
            td.textContent = cell === undefined || cell === null ? '' : String(cell);
          }
          tr.appendChild(td);
        });
        tbody.appendChild(tr);
      });
    }
    table.appendChild(tbody);
    return table;
  }

  function badgeEl(text, kind) {
    return createEl('span', text, `badge ${kind || 'warn'}`);
  }

  function getApiKey() {
    const inp = qs('#apiKeyInput');
    return inp ? inp.value.trim() : '';
  }

  async function api(method, path, body) {
    const headers = { 'X-API-Key': getApiKey() };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(path, {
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

  function populateFacilitySelects(facilities) {
    const ids = [
      '#patchFacilitySelect',
      '#revocationFacilitySelect',
      '#baselineFacilitySelect',
      '#incidentFacilitySelect',
      '#vaultFacilitySelect',
      '#inviteFacilitySelect',
    ];
    ids.forEach((sel) => {
      const el = qs(sel);
      if (!el) return;
      clearEl(el);
      facilities.forEach((f) => {
        const opt = document.createElement('option');
        opt.value = f.id;
        opt.textContent = `${f.name} (${f.regionalEntity} · ${f.ncrId})`;
        el.appendChild(opt);
      });
    });
  }

  async function syncOverview() {
    const data = await api('GET', '/api/overview');
    cachedGovernance = data.governance;

    const kpiGrid = qs('#kpiGrid');
    clearEl(kpiGrid);
    const cards = [
      ['BES Facilities Passing', `${data.kpis.facilitiesPassing} / ${data.kpis.facilitiesTotal}`],
      ['CIP-007 Overdue 35d', data.kpis.overduePatches35d],
      ['CIP-004 Open 24h Rev.', data.kpis.openRevocations24h],
      ['CIP-010 Drifted Baselines', data.kpis.driftedBaselines],
      ['CIP-008 Open Incidents', `${data.kpis.openCip008Incidents} (${data.kpis.overdueEisacIncidents} overdue)`],
      ['FERC FPA §316A Exposure', data.fercExposure.combinedExposureUsd],
    ];
    cards.forEach(([label, val]) => {
      const card = createEl('div', null, 'card');
      card.appendChild(createEl('div', label, 'kpi-label'));
      card.appendChild(createEl('div', val, 'kpi-value'));
      kpiGrid.appendChild(card);
    });

    const wrap = qs('#gatesTableWrap');
    clearEl(wrap);
    wrap.appendChild(
      buildTable(
        ['Facility', 'NCR / ESP', 'Region', 'Impact', 'Decision', 'Readiness', 'Blockers'],
        (data.gates || []).map((g) => [
          g.facilityName,
          `${g.ncrId} / ${g.espId}`,
          g.regionalEntity,
          g.impactRating,
          badgeEl(g.decision, g.decision === 'PASS' ? 'pass' : 'blocked'),
          `${g.readinessScore}%`,
          g.blockers.length > 0 ? g.blockers.join(' | ') : 'Cleared',
        ])
      )
    );
  }

  async function syncFacilitiesAndControls() {
    const [facData, ctlData] = await Promise.all([api('GET', '/api/facilities'), api('GET', '/api/controls')]);
    cachedFacilities = facData.facilities || [];
    populateFacilitySelects(cachedFacilities);

    const fWrap = qs('#facilitiesListWrap');
    clearEl(fWrap);
    fWrap.appendChild(
      buildTable(
        ['ID', 'Name', 'Region', 'Role', 'NCR / ESP', 'Impact', 'Certified', 'Gate'],
        cachedFacilities.map((f) => [
          f.id,
          f.name,
          f.regionalEntity,
          f.functionalRole,
          `${f.ncrId} / ${f.espId}`,
          f.classification.impactRating,
          f.cipSeniorManagerCertified ? 'CERTIFIED' : 'PENDING',
          badgeEl(f.gate.decision, f.gate.decision === 'PASS' ? 'pass' : 'blocked'),
        ])
      )
    );

    const cWrap = qs('#controlsListWrap');
    clearEl(cWrap);
    cWrap.appendChild(
      buildTable(
        ['Control', 'Facility', 'Standard', 'Title', 'Status'],
        (ctlData.controls || []).slice(0, 30).map((c) => [
          c.code,
          c.facilityId,
          c.standard,
          c.title,
          badgeEl(c.status, c.status === 'COMPLIANT' ? 'pass' : 'warn'),
        ])
      )
    );
  }

  async function syncPatchesAndRevocations() {
    const [patData, revData] = await Promise.all([api('GET', '/api/patches'), api('GET', '/api/revocations')]);
    const pWrap = qs('#patchesTableWrap');
    clearEl(pWrap);
    pWrap.appendChild(
      buildTable(
        ['ID', 'Facility', 'BES Asset', 'Advisory / CVE', '35d SLA', 'Status'],
        (patData.patches || []).map((p) => [
          p.id,
          p.facilityId,
          p.besAssetId,
          `${p.advisoryId} (${p.cveId})`,
          badgeEl(p.sla.complianceStatus, p.sla.slaBreached ? 'blocked' : 'pass'),
          p.status,
        ])
      )
    );

    const rWrap = qs('#revocationsTableWrap');
    clearEl(rWrap);
    rWrap.appendChild(
      buildTable(
        ['ID', 'Facility', 'Personnel', 'Trigger', 'Elapsed / Limit', 'Status'],
        (revData.revocations || []).map((r) => [
          r.id,
          r.facilityId,
          `${r.personnelName} (${r.employeeId})`,
          r.triggerType,
          badgeEl(
            `${r.evaluation.elapsedHours}h / ${r.evaluation.slaHoursLimit}h`,
            r.evaluation.compliant ? 'pass' : 'blocked'
          ),
          r.status,
        ])
      )
    );
  }

  async function syncBaselines() {
    const data = await api('GET', '/api/baselines');
    const wrap = qs('#baselinesTableWrap');
    clearEl(wrap);
    wrap.appendChild(
      buildTable(
        ['ID', 'Facility', 'BES Asset', 'OS / Firmware', 'TCA', 'Drift', 'Score', 'Status'],
        (data.baselines || []).map((b) => [
          b.id,
          b.facilityId,
          b.besAssetId,
          b.osFirmwareVersion,
          b.isTransientCyberAsset ? 'TCA' : 'BES',
          badgeEl(
            b.evaluation && b.evaluation.driftDetected ? 'DRIFT' : 'CLEAN',
            b.evaluation && b.evaluation.passed ? 'pass' : 'blocked'
          ),
          b.evaluation ? `${b.evaluation.integrityScore}/100` : '0',
          b.status,
        ])
      )
    );
  }

  async function syncOps() {
    const [incData, vndData, wavData] = await Promise.all([
      api('GET', '/api/incidents'),
      api('GET', '/api/vendors'),
      api('GET', '/api/waivers'),
    ]);
    const iWrap = qs('#incidentsTableWrap');
    clearEl(iWrap);
    iWrap.appendChild(
      buildTable(
        ['ID', 'Facility', 'Title', 'Tier', 'Elapsed / Limit', 'E-ISAC / CISA', 'Status'],
        (incData.incidents || []).map((i) => [
          i.id,
          i.facilityId,
          i.title,
          i.classification,
          badgeEl(
            `${i.sla.elapsedMinutes}m / ${i.sla.slaMinutesLimit}m`,
            i.sla.slaBreached ? 'blocked' : 'pass'
          ),
          `${i.eisacRefNumber || 'PENDING'} / ${i.cisaRefNumber || 'PENDING'}`,
          i.status,
        ])
      )
    );

    const vWrap = qs('#vendorsTableWrap');
    clearEl(vWrap);
    vWrap.appendChild(
      buildTable(
        ['ID', 'Facility', 'Vendor', 'Product Line', 'CIP-013 Score', 'Status'],
        (vndData.vendors || []).map((v) => [
          v.id,
          v.facilityId,
          v.vendorName,
          v.productLine,
          badgeEl(`${v.evaluation.score}%`, v.evaluation.passed ? 'pass' : 'blocked'),
          v.status,
        ])
      )
    );

    const wWrap = qs('#waiversTableWrap');
    clearEl(wWrap);
    wWrap.appendChild(
      buildTable(
        ['ID', 'Facility', 'Exception Code', 'Requirement', 'Expires', 'Status'],
        (wavData.waivers || []).map((w) => [w.id, w.facilityId, w.exceptionCode, w.cipRequirement, w.expiresAt, w.status])
      )
    );
  }

  async function syncVaultAndPortal() {
    const vaultData = await api('GET', '/api/vault');
    const vWrap = qs('#vaultTableWrap');
    clearEl(vWrap);
    vWrap.appendChild(
      buildTable(
        ['ID', 'Facility', 'Title', 'Type', 'KEK', 'Legal Hold', 'Retention'],
        (vaultData.records || []).map((r) => [
          r.id,
          r.facilityId,
          r.title,
          r.artifactType,
          r.kekId,
          r.legalHold ? 'HELD' : 'NONE',
          `${r.retentionMonths}m`,
        ])
      )
    );

    try {
      const invData = await api('GET', '/api/portal-invites');
      const iWrap = qs('#invitesTableWrap');
      clearEl(iWrap);
      iWrap.appendChild(
        buildTable(
          ['Invite ID', 'Facility', 'Recipient', 'Role', 'Status', 'Expires'],
          (invData.invites || []).map((i) => [i.id, i.facilityId, i.recipientName, i.portalRole, i.status, i.expiresAt])
        )
      );
    } catch {
      const iWrap = qs('#invitesTableWrap');
      clearEl(iWrap);
      iWrap.appendChild(createEl('p', 'Portal invites require CIP_SENIOR_MANAGER / COMPLIANCE_LEAD / ADMIN role.'));
    }
  }

  async function syncAuditAndHooks() {
    const auditData = await api('GET', '/api/audit');
    const meta = qs('#auditMeta');
    clearEl(meta);
    meta.appendChild(
      createEl(
        'p',
        `SHA-256 Chain Valid: ${auditData.integrity.valid} | Chained Records: ${auditData.integrity.count} | Head: ${String(auditData.integrity.headHash || '').slice(0, 16)}...`
      )
    );
    const aWrap = qs('#auditTableWrap');
    clearEl(aWrap);
    aWrap.appendChild(
      buildTable(
        ['Seq', 'Timestamp', 'Action', 'Actor', 'Region', 'Summary'],
        (auditData.entries || []).slice(0, 30).map((e) => [e.seq, e.ts, e.action, `${e.actorId} (${e.actorRole})`, e.regionScope, e.summary])
      )
    );

    try {
      const whData = await api('GET', '/api/webhooks');
      const wWrap = qs('#webhooksTableWrap');
      clearEl(wWrap);
      wWrap.appendChild(
        buildTable(
          ['ID', 'Name', 'URL', 'Events', 'Dual-Secret'],
          (whData.webhooks || []).map((w) => [w.id, w.name, w.url, (w.events || []).join(', '), w.hasPreviousSecret ? 'ACTIVE' : 'SINGLE'])
        )
      );
    } catch {
      const wWrap = qs('#webhooksTableWrap');
      clearEl(wWrap);
      wWrap.appendChild(createEl('p', 'Webhooks require CIP_SENIOR_MANAGER or ADMIN role.'));
    }
  }

  async function syncAll() {
    try {
      await syncOverview();
      await syncFacilitiesAndControls();
      await syncPatchesAndRevocations();
      await syncBaselines();
      await syncOps();
      await syncVaultAndPortal();
      await syncAuditAndHooks();
    } catch (err) {
      showToast(`Sync error: ${err.message}`);
    }
  }

  async function downloadCsv(route, filename) {
    try {
      const res = await fetch(route, { headers: { 'X-API-Key': getApiKey() } });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      showToast(`Export error: ${err.message}`);
    }
  }

  document.addEventListener('DOMContentLoaded', () => {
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
      qs('#apiKeyInput').value = ev.target.value;
      syncAll();
    });

    qs('#refreshAllBtn').addEventListener('click', syncAll);

    qs('#runRadarBtn').addEventListener('click', async () => {
      try {
        const res = await api('POST', '/api/radar/run', { forceBypassCooldown: true });
        showToast(`Posture Radar ${res.id} signed (${res.passCount}/${res.facilityCount} PASS)`);
        await syncAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    qs('#toggleFreezeBtn').addEventListener('click', async () => {
      try {
        const currentlyActive = Boolean(cachedGovernance && cachedGovernance.globalFreeze && cachedGovernance.globalFreeze.active);
        await api('POST', '/api/governance/freeze', {
          active: !currentlyActive,
          reason: !currentlyActive ? 'FERC / Regional Entity NERC CIP Audit Hold' : 'Audit freeze lifted',
        });
        showToast(`Global FERC Audit Freeze ${!currentlyActive ? 'ENABLED' : 'RELEASED'}`);
        await syncAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    qs('#rotateJwksBtn').addEventListener('click', async () => {
      try {
        const res = await api('POST', '/api/keys/rotate', {});
        showToast(`Rotated Ed25519 JWKS active kid -> ${res.activeKid}`);
        await syncAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    qs('#facilityForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const fd = new FormData(ev.target);
      try {
        const res = await api('POST', '/api/facilities', Object.fromEntries(fd.entries()));
        ev.target.reset();
        showToast(`Registered ${res.facility.name} (${res.facility.classification.impactRating} Impact)`);
        await syncAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    qs('#patchForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const fd = new FormData(ev.target);
      try {
        const res = await api('POST', '/api/patches', Object.fromEntries(fd.entries()));
        ev.target.reset();
        showToast(`Logged CIP-007 patch ${res.patch.advisoryId}`);
        await syncAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    qs('#revocationForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const fd = new FormData(ev.target);
      try {
        const res = await api('POST', '/api/revocations', Object.fromEntries(fd.entries()));
        ev.target.reset();
        showToast(`Logged CIP-004 revocation ${res.revocation.id}`);
        await syncAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    qs('#baselineForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const fd = new FormData(ev.target);
      try {
        const res = await api('POST', '/api/baselines', Object.fromEntries(fd.entries()));
        ev.target.reset();
        showToast(`Submitted CIP-010 baseline ${res.baseline.id}`);
        await syncAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    qs('#incidentForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const fd = new FormData(ev.target);
      try {
        const res = await api('POST', '/api/incidents', Object.fromEntries(fd.entries()));
        ev.target.reset();
        showToast(`Opened CIP-008 incident ${res.incident.id}`);
        await syncAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    qs('#vaultForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const fd = new FormData(ev.target);
      try {
        const res = await api('POST', '/api/vault', Object.fromEntries(fd.entries()));
        ev.target.reset();
        showToast(`Encrypted BCSI artifact ${res.record.id}`);
        await syncAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    qs('#rotateKekBtn').addEventListener('click', async () => {
      try {
        const res = await api('POST', '/api/vault/rotate-kek', {});
        showToast(`Rotated Vault KEK -> ${res.newKekId} (${res.rewrapped} DEKs rewrapped)`);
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
        showToast(`Created portal invite ${res.invite.id}`);
        await syncAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    qs('#webhookForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const fd = new FormData(ev.target);
      try {
        const res = await api('POST', '/api/webhooks', Object.fromEntries(fd.entries()));
        ev.target.reset();
        showToast(`Registered webhook ${res.webhook.id}`);
        await syncAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    qs('#expFacilitiesCsv').addEventListener('click', () => downloadCsv('/api/exports/facilities.csv', 'nercforge-bes-facilities.csv'));
    qs('#expPatchesCsv').addEventListener('click', () => downloadCsv('/api/exports/patches.csv', 'nercforge-cip007-patches.csv'));
    qs('#expRevocationsCsv').addEventListener('click', () => downloadCsv('/api/exports/revocations.csv', 'nercforge-cip004-revocations.csv'));
    qs('#expBaselinesCsv').addEventListener('click', () => downloadCsv('/api/exports/baselines.csv', 'nercforge-cip010-baselines.csv'));
    qs('#expIncidentsCsv').addEventListener('click', () => downloadCsv('/api/exports/incidents.csv', 'nercforge-cip008-incidents.csv'));
    qs('#openDossierBtn').addEventListener('click', async () => {
      const targetFac = cachedFacilities[0] ? cachedFacilities[0].id : 'fac_wecc_cc';
      try {
        const html = await api('GET', `/api/facilities/${encodeURIComponent(targetFac)}/dossier.html`);
        const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        window.open(url, '_blank', 'noopener');
      } catch (err) {
        showToast(err.message);
      }
    });

    syncAll();
  });
})();
