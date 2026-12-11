'use strict';

(function () {
  const $ = (id) => document.getElementById(id);

  function setStatus(msg) {
    const el = $('statusBanner');
    if (el) el.textContent = msg;
  }

  function getApiKey() {
    const el = $('apiKeyInput');
    return el ? el.value.trim() : '';
  }

  function getEsigPin() {
    const el = $('esigPinInput');
    return el ? el.value.trim() : '';
  }

  async function apiFetch(route, options = {}) {
    const headers = Object.assign({ 'X-API-Key': getApiKey() }, options.headers || {});
    if (options.body && !headers['Content-Type']) headers['Content-Type'] = 'application/json';
    const res = await fetch(route, {
      method: options.method || 'GET',
      headers,
      body: options.body ? JSON.stringify(options.body) : undefined,
    });
    const text = await res.text();
    let data = null;
    try {
      data = JSON.parse(text);
    } catch {
      data = text;
    }
    if (!res.ok) {
      const msg = (data && data.error) || `HTTP ${res.status}`;
      throw new Error(msg);
    }
    return data;
  }

  function td(text, className) {
    const cell = document.createElement('td');
    if (className) cell.className = className;
    cell.textContent = text === null || text === undefined ? '' : String(text);
    return cell;
  }

  function badge(text, kind) {
    const span = document.createElement('span');
    span.className = `badge ${kind}`;
    span.textContent = text;
    return span;
  }

  function renderKpis(overview) {
    const grid = $('kpiGrid');
    const items = [
      ['Medical Device Lines', `${overview.deviceLinesPassed}/${overview.totalDeviceLines} Cleared`],
      ['Hospital IoMT Nodes', String(overview.totalIomtNodes)],
      ['Open MedWatch Incidents', String(overview.openIncidentsCount)],
      ['Clinical & Statutory Exposure', overview.totalExposureFormatted || '$0.00'],
    ];
    const cards = items.map(([label, val]) => {
      const card = document.createElement('div');
      card.className = 'kpi-card';
      const l = document.createElement('div');
      l.className = 'kpi-label';
      l.textContent = label;
      const v = document.createElement('div');
      v.className = 'kpi-value';
      v.textContent = val;
      card.append(l, v);
      return card;
    });
    grid.replaceChildren(...cards);
  }

  function renderDevices(overview) {
    const tbody = $('devicesTbody');
    const rows = (overview.deviceLines || []).map((d) => {
      const tr = document.createElement('tr');
      const infoTd = document.createElement('td');
      const strong = document.createElement('strong');
      strong.textContent = d.name;
      const sub = document.createElement('div');
      sub.className = 'mono';
      sub.textContent = `${d.fdaSubmissionId} • UDI ${d.udiDi} • ${d.mds2DocId}`;
      infoTd.append(strong, sub);

      const gateTd = document.createElement('td');
      const kind = d.gate.decision === 'PASS' ? 'pass' : d.gate.decision === 'FROZEN' ? 'warn' : 'blocked';
      gateTd.append(badge(d.gate.decision, kind));

      const actTd = document.createElement('td');
      const btnCert = document.createElement('button');
      btnCert.type = 'button';
      btnCert.className = 'secondary';
      btnCert.textContent = 'Certify MSDL1';
      btnCert.addEventListener('click', async () => {
        try {
          await apiFetch(`/api/devices/${encodeURIComponent(d.id)}/certify`, {
            method: 'POST',
            body: { esigPin: getEsigPin(), signatureMeaning: 'FDA_524B_DEVICE_LINE_CERTIFIED' },
          });
          setStatus(`Certified FDA §524B readiness for ${d.name}`);
          await syncAll();
        } catch (err) {
          setStatus(`Certify failed: ${err.message}`);
        }
      });
      actTd.append(btnCert);

      tr.append(
        infoTd,
        td(`${d.fdaDeviceClass} / ${d.careDomain}`),
        td(`${d.gate.controlsPassed}/${d.gate.controlsTotal}`),
        gateTd,
        td(d.financialExposure ? d.financialExposure.totalExposureFormatted : '$0.00', 'mono'),
        actTd
      );
      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  function renderNodes(data) {
    const tbody = $('nodesTbody');
    const rows = (data.iomtNodes || []).map((n) => {
      const tr = document.createElement('tr');
      const stTd = document.createElement('td');
      stTd.append(badge(n.approvalStatus, n.approvalStatus === 'APPROVED' ? 'pass' : 'warn'));
      tr.append(
        td(n.name),
        td(n.vlanSegment, 'mono'),
        td(n.dedicatedIomtVlanIsolated ? 'ISOLATED' : 'SHARED'),
        td(n.tls13ClinicalTelemetry ? 'TLS 1.3' : 'OPEN'),
        td(n.signedSecureBootEnabled ? 'SIGNED' : 'UNSIGNED'),
        stTd
      );
      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  function renderSboms(data) {
    const tbody = $('sbomsTbody');
    const rows = (data.sbomPackages || []).map((s) => {
      const tr = document.createElement('tr');
      const stTd = document.createElement('td');
      stTd.append(badge(s.approvalStatus, s.approvalStatus === 'APPROVED' ? 'pass' : 'warn'));
      tr.append(
        td(s.title),
        td(s.sbomFormat, 'mono'),
        td(String(s.componentCount)),
        td(s.zeroUnmitigatedCisaKev ? 'ZERO KEV' : 'UNMITIGATED KEV'),
        td(`${s.daysSincePenTest}d`),
        stTd
      );
      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  function renderPatches(data) {
    const tbody = $('patchesTbody');
    const rows = (data.kevPatches || []).map((p) => {
      const tr = document.createElement('tr');
      const stTd = document.createElement('td');
      stTd.append(badge(p.approvalStatus, p.approvalStatus === 'APPROVED' ? 'pass' : 'warn'));
      tr.append(
        td(p.cveId, 'mono'),
        td(p.affectedComponent),
        td(String(p.cvssScore)),
        td(p.cisaKevListed ? 'CISA KEV' : 'Standard'),
        td(`${p.remediationDays}d`),
        stTd
      );
      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  function renderIncidents(data) {
    const tbody = $('incidentsTbody');
    const rows = (data.incidents || []).map((i) => {
      const tr = document.createElement('tr');
      const stTd = document.createElement('td');
      stTd.append(badge(i.status, i.status === 'CLOSED' ? 'pass' : 'blocked'));
      tr.append(
        td(i.title),
        td(i.severity),
        td(i.clinicalContainmentVerified ? 'YES' : 'NO'),
        td(i.clocks ? i.clocks.hisac24hStatus : 'PENDING'),
        td(i.clocks ? i.clocks.fda5DayMdrStatus : 'PENDING'),
        stTd
      );
      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  function renderVendors(data) {
    const tbody = $('vendorsTbody');
    const rows = (data.vendors || []).map((v) => {
      const tr = document.createElement('tr');
      const stTd = document.createElement('td');
      stTd.append(badge(v.approvalStatus, v.approvalStatus === 'APPROVED' ? 'pass' : 'warn'));
      tr.append(
        td(v.vendorName),
        td(v.componentCategory),
        td(v.mds2DocId, 'mono'),
        td(v.sbomFlowDownVerified ? 'VERIFIED' : 'MISSING'),
        stTd
      );
      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  function renderVaultAndAudit(vaultData, auditData) {
    const vTbody = $('vaultTbody');
    const vRows = (vaultData.records || []).map((r) => {
      const tr = document.createElement('tr');
      tr.append(
        td(r.id, 'mono'),
        td(r.title),
        td(r.artifactType, 'mono'),
        td(`${r.retentionMonths}m`),
        td(r.legalHold ? 'HOLD' : 'NONE'),
        td(r.shredded ? 'SHREDDED' : 'ENCRYPTED')
      );
      return tr;
    });
    vTbody.replaceChildren(...vRows);

    const aTbody = $('auditTbody');
    const aRows = (auditData.entries || []).slice(0, 20).map((e) => {
      const tr = document.createElement('tr');
      tr.append(
        td(String(e.seq), 'mono'),
        td(e.action, 'mono'),
        td(`${e.actorId} (${e.actorRole})`),
        td(e.summary),
        td((e.hash || '').slice(0, 14), 'mono')
      );
      return tr;
    });
    aTbody.replaceChildren(...aRows);
  }

  async function downloadCsv(route, filename) {
    const res = await fetch(route, { headers: { 'X-API-Key': getApiKey() } });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.append(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  async function syncAll() {
    try {
      const [overview, nodes, sboms, patches, incidents, vendors, vaultData, auditData] = await Promise.all([
        apiFetch('/api/overview'),
        apiFetch('/api/iomt-nodes'),
        apiFetch('/api/sbom-packages'),
        apiFetch('/api/kev-patches'),
        apiFetch('/api/incidents'),
        apiFetch('/api/vendors'),
        apiFetch('/api/vault'),
        apiFetch('/api/audit'),
      ]);
      renderKpis(overview);
      renderDevices(overview);
      renderNodes(nodes);
      renderSboms(sboms);
      renderPatches(patches);
      renderIncidents(incidents);
      renderVendors(vendors);
      renderVaultAndAudit(vaultData, auditData);
      setStatus(`Synced MedSecForge Studio — ${overview.deviceLinesPassed}/${overview.totalDeviceLines} medical device lines cleared.`);
    } catch (err) {
      setStatus(`Sync error: ${err.message}`);
    }
  }

  function wireEvents() {
    const tabs = $('mainTabs');
    if (tabs) {
      tabs.addEventListener('click', (ev) => {
        const btn = ev.target.closest('button[data-view]');
        if (!btn) return;
        const view = btn.getAttribute('data-view');
        tabs.querySelectorAll('button').forEach((b) => b.classList.toggle('active', b === btn));
        document.querySelectorAll('section.view').forEach((s) => s.classList.toggle('active', s.id === `view-${view}`));
      });
    }

    $('btnRefreshAll').addEventListener('click', () => syncAll());

    $('btnRunRadar').addEventListener('click', async () => {
      try {
        const run = await apiFetch('/api/radar/run', { method: 'POST', body: {} });
        setStatus(`Clinical Radar ${run.id} completed: ${run.deviceLinesPassed}/${run.totalDeviceLines} cleared (${run.findingsCount} findings).`);
        await syncAll();
      } catch (err) {
        setStatus(`Radar error: ${err.message}`);
      }
    });

    $('btnCreateDevice').addEventListener('click', async () => {
      try {
        await apiFetch('/api/devices', {
          method: 'POST',
          body: {
            name: $('devName').value.trim(),
            manufacturerName: $('devManufacturer').value.trim(),
            fdaSubmissionId: $('devFdaId').value.trim(),
            udiDi: $('devUdiDi').value.trim(),
            mds2DocId: $('devMds2').value.trim(),
            careDomain: $('devCareDomain').value,
          },
        });
        setStatus('Registered new medical device line.');
        await syncAll();
      } catch (err) {
        setStatus(`Registration error: ${err.message}`);
      }
    });

    $('btnExportNodesCsv').addEventListener('click', () =>
      downloadCsv('/api/exports/iomt-nodes.csv', 'medsecforge-iomt-nodes.csv').catch((e) => setStatus(e.message))
    );

    $('btnExportIncidentsCsv').addEventListener('click', () =>
      downloadCsv('/api/exports/incidents.csv', 'medsecforge-incidents.csv').catch((e) => setStatus(e.message))
    );

    $('btnCreateInvite').addEventListener('click', async () => {
      try {
        const inv = await apiFetch('/api/portal/invites', {
          method: 'POST',
          body: {
            deviceLineId: $('invDeviceLineId').value.trim(),
            audience: $('invAudience').value,
            recipientName: $('invRecipient').value.trim(),
          },
        });
        $('inviteOutput').textContent = `Invite ${inv.id} | PIN: ${inv.pin} | URL: ${inv.portalUrl}`;
      } catch (err) {
        setStatus(`Invite error: ${err.message}`);
      }
    });

    $('btnRotateKek').addEventListener('click', async () => {
      try {
        const res = await apiFetch('/api/vault/rotate-kek', { method: 'POST', body: {} });
        setStatus(`Vault KEK rotated to ${res.newKekId} (${res.rewrapped} DEKs rewrapped).`);
        await syncAll();
      } catch (err) {
        setStatus(`KEK rotation error: ${err.message}`);
      }
    });

    $('btnVerifyAudit').addEventListener('click', async () => {
      try {
        const res = await apiFetch('/api/audit/verify');
        setStatus(`SHA-256 Audit Chain Verified: valid=${res.valid}, entries=${res.count}`);
      } catch (err) {
        setStatus(`Audit verify error: ${err.message}`);
      }
    });
  }

  wireEvents();
  syncAll();
})();
