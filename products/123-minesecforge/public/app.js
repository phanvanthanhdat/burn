'use strict';

(function () {
  const apiKeySelect = document.getElementById('apiKeySelect');
  const esigPinInput = document.getElementById('esigPinInput');
  const statusBanner = document.getElementById('statusBanner');
  const navTabs = document.getElementById('navTabs');

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function showBanner(msg, isError) {
    statusBanner.textContent = msg;
    statusBanner.classList.remove('hidden', 'error');
    if (isError) statusBanner.classList.add('error');
  }

  async function api(path, options = {}) {
    const headers = {
      'X-API-Key': apiKeySelect.value,
      ...(options.headers || {}),
    };
    if (options.body !== undefined) {
      headers['Content-Type'] = 'application/json';
    }
    const res = await fetch(path, {
      method: options.method || 'GET',
      headers,
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
    });
    const text = await res.text();
    let json = null;
    try {
      json = JSON.parse(text);
    } catch {
      json = null;
    }
    if (!res.ok) {
      const msg = (json && json.error) || `HTTP ${res.status}`;
      showBanner(msg, true);
      throw new Error(msg);
    }
    return { json, text, status: res.status };
  }

  function badgeForStatus(status) {
    const s = String(status || '').toUpperCase();
    const cls =
      s === 'PASS' || s === 'APPROVED' || s === 'GREEN' || s === 'CLOSED'
        ? 'badge pass'
        : s === 'BLOCKED' || s === 'FAIL' || s === 'RED' || s === 'FROZEN' || s === 'EMERGENCY_EVAC'
          ? 'badge blocked'
          : 'badge warn';
    return el('span', cls, s);
  }

  function renderOverview(data) {
    const grid = document.getElementById('kpiGrid');
    const s = data.summary || {};
    const kpis = [
      ['Mine Sites in Scope', s.totalSites],
      ['Gate Cleared (PASS)', s.passedSites],
      ['Gate Blocked', s.blockedSites],
      ['Active Blockers', s.alertCount],
      ['Autonomous Fleet Zones', s.fleetZonesCount],
      ['Piezometer Checks', s.telemetryChecksCount],
      ['Open Incidents', s.openIncidentsCount],
      ['15-Yr Vault Artifacts', s.vaultItemsCount],
    ];
    grid.replaceChildren(
      ...kpis.map(([label, val]) => {
        const card = el('div', 'kpi-card');
        card.append(el('div', 'kpi-label', label), el('div', 'kpi-value', val));
        return card;
      })
    );

    const alertsBox = document.getElementById('alertsList');
    const alerts = data.alerts || [];
    if (alerts.length === 0) {
      alertsBox.replaceChildren(el('p', 'muted', 'All mine sites and tailings storage facilities pass GISTM/MSHA/IEC 62443 checks.'));
      return;
    }
    alertsBox.replaceChildren(
      ...alerts.map((a) => {
        const row = el('div', 'row-item');
        const info = el('div');
        info.append(
          el('strong', '', `${a.siteName} (${a.mshaMineId} / ${a.tsfId})`),
          el('div', 'muted', `${a.code}: ${a.message}`)
        );
        row.append(info, badgeForStatus(a.severity));
        return row;
      })
    );
  }

  function renderSites(data) {
    const box = document.getElementById('sitesList');
    const sites = data.sites || [];
    box.replaceChildren(
      ...sites.map((site) => {
        const card = el('div', 'card');
        const head = el('div', 'row-item');
        const titleBox = el('div');
        titleBox.append(
          el('h3', '', `${site.name} [${site.mshaMineId} | ${site.tsfId}]`),
          el(
            'div',
            'muted',
            `GISTM ${site.gistmClass} | ${site.commodity} | ${site.region} | EoR: ${site.eorFirm} | Exposure: ${site.evaluation.exposure.totalExposureUsd}`
          )
        );
        const actions = el('div', 'btn-row');
        actions.append(badgeForStatus(site.evaluation.gateStatus));

        const certifyBtn = el('button', 'btn-primary', 'Certify MSST1');
        certifyBtn.type = 'button';
        certifyBtn.addEventListener('click', async () => {
          await api(`/api/sites/${encodeURIComponent(site.id)}/certify`, {
            method: 'POST',
            headers: { 'X-ESIG-PIN': esigPinInput.value },
            body: {},
          });
          showBanner(`Site ${site.name} certified with Ed25519 MSST1.`, false);
          refreshAll();
        });

        const freezeBtn = el('button', 'btn-danger', site.frozen ? 'Unfreeze Site' : 'Emergency Freeze');
        freezeBtn.type = 'button';
        freezeBtn.addEventListener('click', async () => {
          const ep = site.frozen ? 'unfreeze' : 'freeze';
          await api(`/api/sites/${encodeURIComponent(site.id)}/${ep}`, {
            method: 'POST',
            headers: { 'X-ESIG-PIN': esigPinInput.value },
            body: { reason: 'Executive GISTM/MSHA Safety Action' },
          });
          showBanner(`Updated freeze status for ${site.name}.`, false);
          refreshAll();
        });

        actions.append(certifyBtn, freezeBtn);
        head.append(titleBox, actions);
        card.append(head);
        return card;
      })
    );
  }

  function renderFleets(data) {
    const box = document.getElementById('fleetsList');
    const fleets = data.fleets || [];
    box.replaceChildren(
      ...fleets.map((f) => {
        const card = el('div', 'card');
        const row = el('div', 'row-item');
        const info = el('div');
        info.append(
          el('h3', '', `${f.ahsFleetId} — ${f.oemVendor} (${f.truckCount} Haul Trucks)`),
          el(
            'div',
            'muted',
            `IEC 62443 SL-${f.slAchieved}/SL-${f.slTarget} | A-Stop Air-Gap: ${f.aStopAirGapped} | Remote Override Blocked: ${f.remoteOverrideDisabled}`
          )
        );
        const right = el('div', 'btn-row');
        right.append(badgeForStatus(f.status));
        if (f.status !== 'APPROVED') {
          const btn = el('button', 'btn-primary', 'Approve MSFL1');
          btn.type = 'button';
          btn.addEventListener('click', async () => {
            await api(`/api/fleets/${encodeURIComponent(f.id)}/approve`, {
              method: 'POST',
              headers: { 'X-ESIG-PIN': esigPinInput.value },
              body: {},
            });
            showBanner(`Approved autonomous fleet zone ${f.ahsFleetId}.`, false);
            refreshAll();
          });
          right.append(btn);
        }
        row.append(info, right);
        card.append(row);
        return card;
      })
    );
  }

  function renderTelemetry(data) {
    const box = document.getElementById('telemetryList');
    const items = data.telemetry || [];
    box.replaceChildren(
      ...items.map((t) => {
        const card = el('div', 'card');
        const row = el('div', 'row-item');
        const info = el('div');
        info.append(
          el('h3', '', `${t.sensorId} (${t.sensorType}) — Value: ${t.readingValue}`),
          el(
            'div',
            'muted',
            `Amber: ${t.amberThreshold} | Red: ${t.redThreshold} | Crypto Signature Valid: ${t.sensorSignatureValid} | Flatline: ${t.flatlineDetected}`
          )
        );
        const right = el('div', 'btn-row');
        right.append(badgeForStatus(t.tarpLevel), badgeForStatus(t.status));
        if (t.status !== 'APPROVED') {
          const btn = el('button', 'btn-primary', 'Sign MSTL1');
          btn.type = 'button';
          btn.addEventListener('click', async () => {
            await api(`/api/telemetry/${encodeURIComponent(t.id)}/approve`, {
              method: 'POST',
              headers: { 'X-ESIG-PIN': esigPinInput.value },
              body: {},
            });
            showBanner(`Signed piezometer telemetry ${t.sensorId}.`, false);
            refreshAll();
          });
          right.append(btn);
        }
        row.append(info, right);
        card.append(row);
        return card;
      })
    );
  }

  function renderIncidentsAndAudits(incData, audData) {
    const incBox = document.getElementById('incidentsList');
    const incidents = incData.incidents || [];
    if (incidents.length === 0) {
      incBox.replaceChildren(el('p', 'muted', 'No MSHA §50.10 or GISTM TARP incidents recorded.'));
    } else {
      incBox.replaceChildren(
        ...incidents.map((i) => {
          const row = el('div', 'row-item');
          const info = el('div');
          info.append(
            el('strong', '', `${i.type} (${i.id})`),
            el('div', 'muted', `${i.summary} | Notice Due: ${i.initialNoticeDueAt}`)
          );
          row.append(info, badgeForStatus(i.status));
          return row;
        })
      );
    }

    const audBox = document.getElementById('auditsList');
    const audits = audData.audits || [];
    audBox.replaceChildren(
      ...audits.map((a) => {
        const row = el('div', 'row-item');
        const info = el('div');
        info.append(
          el('strong', '', `${a.auditType} — ${a.auditorFirm}`),
          el('div', 'muted', `FoS: ${a.safetyFactorVerified} | Open Critical: ${a.openCriticalFindings}`)
        );
        row.append(info, badgeForStatus(a.status));
        return row;
      })
    );
  }

  function renderVendorsAndWaivers(vndData, wavData) {
    const vBox = document.getElementById('vendorsList');
    vBox.replaceChildren(
      ...(vndData.vendors || []).map((v) => {
        const row = el('div', 'row-item');
        const info = el('div');
        info.append(
          el('strong', '', `${v.vendorName} (${v.roleType})`),
          el('div', 'muted', `IEC 62443 Certified: ${v.iec62443Certified} | Direct Remote Access: ${v.uncontrolledRemoteAccess}`)
        );
        row.append(info, badgeForStatus(v.status));
        return row;
      })
    );

    const wBox = document.getElementById('waiversList');
    const waivers = wavData.waivers || [];
    if (waivers.length === 0) {
      wBox.replaceChildren(el('p', 'muted', 'No active time-bounded waivers. Statutory safety controls cannot be waived.'));
    } else {
      wBox.replaceChildren(
        ...waivers.map((w) => {
          const row = el('div', 'row-item');
          const info = el('div');
          info.append(
            el('strong', '', `${w.controlCode} (${w.durationDays}d)`),
            el('div', 'muted', w.justification)
          );
          row.append(info, badgeForStatus(w.status));
          return row;
        })
      );
    }
  }

  function renderVaultAndPortal(vaultData, linksData) {
    const vBox = document.getElementById('vaultList');
    vBox.replaceChildren(
      ...(vaultData.items || []).map((item) => {
        const row = el('div', 'row-item');
        const info = el('div');
        info.append(
          el('strong', '', item.title),
          el('div', 'muted', `v${item.keyVersion} AES-256-GCM | Retain ${item.retentionYears}yr | Hold: ${item.legalHold}`)
        );
        row.append(info, badgeForStatus(item.shredded ? 'BLOCKED' : 'PASS'));
        return row;
      })
    );

    const pBox = document.getElementById('portalLinksList');
    pBox.replaceChildren(
      ...(linksData.links || []).map((l) => {
        const row = el('div', 'row-item');
        const info = el('div');
        info.append(
          el('strong', '', `${l.label} (${l.id})`),
          el('div', 'muted', `Site: ${l.siteId} | Audience: ${l.audience}`)
        );
        row.append(info, badgeForStatus(l.active ? 'PASS' : 'BLOCKED'));
        return row;
      })
    );
  }

  async function downloadCsv(url, filename) {
    const res = await api(url);
    const blob = new Blob([res.text], { type: 'text/csv;charset=utf-8' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    a.click();
    URL.revokeObjectURL(a.href);
  }

  async function refreshAll() {
    try {
      const [ov, sites, fleets, tel, inc, aud, vnd, wav, vlt] = await Promise.all([
        api('/api/overview'),
        api('/api/sites'),
        api('/api/fleets'),
        api('/api/telemetry'),
        api('/api/incidents'),
        api('/api/audits'),
        api('/api/vendors'),
        api('/api/waivers'),
        api('/api/vault'),
      ]);
      renderOverview(ov.json);
      renderSites(sites.json);
      renderFleets(fleets.json);
      renderTelemetry(tel.json);
      renderIncidentsAndAudits(inc.json, aud.json);
      renderVendorsAndWaivers(vnd.json, wav.json);
      let linksJson = { links: [] };
      try {
        const lr = await api('/api/portal/links');
        linksJson = lr.json;
      } catch {
        // roles without portal:admin skip link listing
      }
      renderVaultAndPortal(vlt.json, linksJson);
    } catch {
      // banner already shown
    }
  }

  navTabs.addEventListener('click', (evt) => {
    const btn = evt.target.closest('button[data-view]');
    if (!btn) return;
    const viewName = btn.getAttribute('data-view');
    for (const tab of navTabs.querySelectorAll('.tab')) {
      tab.classList.toggle('active', tab === btn);
    }
    for (const sec of document.querySelectorAll('.view')) {
      sec.classList.toggle('hidden', sec.id !== `view-${viewName}`);
    }
  });

  document.getElementById('refreshAllBtn').addEventListener('click', refreshAll);
  apiKeySelect.addEventListener('change', refreshAll);

  document.getElementById('runRadarBtn').addEventListener('click', async () => {
    const res = await api('/api/radar/run', { method: 'POST', body: {} });
    showBanner(`Compliance Radar complete: ${res.json.passedSites}/${res.json.totalSites} sites cleared.`, false);
    refreshAll();
  });

  document.getElementById('createSiteForm').addEventListener('submit', async (evt) => {
    evt.preventDefault();
    const fd = new FormData(evt.target);
    await api('/api/sites', {
      method: 'POST',
      body: {
        name: fd.get('name'),
        mshaMineId: fd.get('mshaMineId'),
        tsfId: fd.get('tsfId'),
        gistmClass: fd.get('gistmClass'),
        commodity: fd.get('commodity'),
        region: fd.get('region'),
        eorFirm: fd.get('eorFirm'),
      },
    });
    evt.target.reset();
    showBanner('Mine site registered successfully.', false);
    refreshAll();
  });

  document.getElementById('verifyAuditBtn').addEventListener('click', async () => {
    const res = await api('/api/audit/verify');
    document.getElementById('auditVerifyOutput').textContent = JSON.stringify(res.json, null, 2);
  });

  document.getElementById('rotateKeysBtn').addEventListener('click', async () => {
    const res = await api('/api/keys/rotate', {
      method: 'POST',
      headers: { 'X-ESIG-PIN': esigPinInput.value },
      body: {},
    });
    showBanner(`Rotated Ed25519 signing key to ${res.json.kid}.`, false);
  });

  document.getElementById('exportSitesCsvBtn').addEventListener('click', () => downloadCsv('/api/exports/sites.csv', 'minesecforge-sites.csv'));
  document.getElementById('exportFleetsCsvBtn').addEventListener('click', () => downloadCsv('/api/exports/fleets.csv', 'minesecforge-fleets.csv'));
  document.getElementById('exportTelemetryCsvBtn').addEventListener('click', () => downloadCsv('/api/exports/telemetry.csv', 'minesecforge-telemetry.csv'));

  refreshAll();
})();
