'use strict';

(function () {
  const apiKeyInput = document.getElementById('apiKeyInput');
  const esigPinInput = document.getElementById('esigPinInput');
  const statusBanner = document.getElementById('statusBanner');

  function setStatus(text) {
    statusBanner.textContent = text;
  }

  function makeBadge(label, cls) {
    const span = document.createElement('span');
    span.className = `badge ${cls || label}`;
    span.textContent = label;
    return span;
  }

  function makeCell(content, className) {
    const td = document.createElement('td');
    if (className) td.className = className;
    if (content instanceof Node) {
      td.appendChild(content);
    } else {
      td.textContent = content === undefined || content === null ? '' : String(content);
    }
    return td;
  }

  async function apiFetch(route, options = {}) {
    const headers = { ...(options.headers || {}) };
    const key = apiKeyInput.value.trim();
    if (key) headers['X-API-Key'] = key;
    if (options.body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(route, {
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
      throw new Error((json && json.error) || `HTTP ${res.status}`);
    }
    return json !== null ? json : text;
  }

  function renderKpis(overview) {
    const grid = document.getElementById('kpiGrid');
    const items = [
      ['Carrier Networks', `${overview.networksPassed}/${overview.totalNetworks} PASS`],
      ['Blocked / Frozen', `${overview.networksBlocked} Blocked • ${overview.networksFrozen} Frozen`],
      ['5GC / BGP / Signaling Nodes', String(overview.totalNetworkNodes)],
      ['Subscribers Protected', Number(overview.totalSubscribers || 0).toLocaleString()],
      ['Open Telecom Incidents', String(overview.openIncidents)],
      ['Ofcom / FCC Financial Exposure', overview.totalExposureFormatted],
    ];
    const cards = items.map(([label, val]) => {
      const card = document.createElement('div');
      card.className = 'card';
      const l = document.createElement('div');
      l.className = 'kpi-label';
      l.textContent = label;
      const v = document.createElement('div');
      v.className = 'kpi-val';
      v.textContent = val;
      card.append(l, v);
      return card;
    });
    grid.replaceChildren(...cards);
  }

  function renderNetworks(overview) {
    const tbody = document.getElementById('networksTbody');
    const rows = (overview.networkGates || []).map((g) => {
      const tr = document.createElement('tr');
      const nameBox = document.createElement('div');
      const strong = document.createElement('strong');
      strong.textContent = g.networkName;
      const sub = document.createElement('div');
      sub.className = 'mono';
      sub.textContent = `${g.asn} • PLMN ${g.plmnId} • ${g.regulatorIdFormatted || g.regulatorId}`;
      nameBox.append(strong, sub);

      const actWrap = document.createElement('div');
      actWrap.className = 'actions-row';
      const btnCert = document.createElement('button');
      btnCert.type = 'button';
      btnCert.textContent = 'Certify TSNW1';
      btnCert.addEventListener('click', async () => {
        try {
          const out = await apiFetch(`/api/networks/${encodeURIComponent(g.networkId)}/certify`, {
            method: 'POST',
            body: {
              esigPin: esigPinInput.value.trim(),
              signatureMeaning: 'TSA_NIS2_NETWORK_CERTIFIED',
            },
          });
          setStatus(`Certified ${g.asn} with Ed25519 TSNW1 (${out.kid})`);
          await syncAll();
        } catch (err) {
          setStatus(`Certification failed: ${err.message}`);
        }
      });

      const btnDossier = document.createElement('button');
      btnDossier.type = 'button';
      btnDossier.className = 'secondary';
      btnDossier.textContent = 'Dossier JSON';
      btnDossier.addEventListener('click', async () => {
        try {
          const pack = await apiFetch(`/api/networks/${encodeURIComponent(g.networkId)}/dossier`);
          setStatus(`Compiled UK TSA/5G/FCC Dossier for ${g.asn}: ${pack.gate.decision} (${pack.controls.length} controls)`);
        } catch (err) {
          setStatus(`Dossier error: ${err.message}`);
        }
      });

      actWrap.append(btnCert, btnDossier);

      tr.append(
        makeCell(nameBox),
        makeCell(`${g.tsaTier} (${g.telcoRegion})`),
        makeCell(`${g.hrvCoreSharePct}% Core / ${g.hrvRanSharePct}% RAN`),
        makeCell(`${g.rpkiRoaCoveragePct}% ROA`),
        makeCell(`${g.controlsVerified}/${g.controlsTotal} (${g.controlScorePct}%)`),
        makeCell(makeBadge(g.decision)),
        makeCell(g.exposure.totalExposureFormatted),
        makeCell(actWrap)
      );
      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  function renderNodes(nodes) {
    const tbody = document.getElementById('nodesTbody');
    const rows = (nodes || []).map((n) => {
      const tr = document.createElement('tr');
      tr.append(
        makeCell(n.name),
        makeCell(n.networkPlane),
        makeCell(`${n.vendorName} (${n.hrvVendorFlag ? 'HRV FLAGGED' : 'TRUSTED'})`),
        makeCell(n.rpkiRovDropInvalid ? 'DROP-INVALID' : 'MISSING'),
        makeCell(n.signalingFirewallActive ? 'ACTIVE' : 'INACTIVE'),
        makeCell(
          `${n.managementPlaneIsolated ? 'PAW' : 'NO-PAW'} / ${n.phishingResistantMfa ? 'MFA' : 'NO-MFA'} / ${
            n.tls13MtlsEnabled ? 'TLS1.3' : 'NO-TLS'
          }`
        ),
        makeCell(makeBadge(n.approvalStatus))
      );
      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  function renderAudits(audits) {
    const tbody = document.getElementById('auditsTbody');
    const rows = (audits || []).map((a) => {
      const tr = document.createElement('tr');
      tr.append(
        makeCell(`${a.stage} — ${a.title}`),
        makeCell(`${a.hrvCoreSharePct}% / ${a.hrvRanSharePct}%`),
        makeCell(`${a.rpkiRoaCoveragePct}%`),
        makeCell(`${a.ss7DiameterLeakRatePct}%`),
        makeCell(`${a.logRetentionMonths} mo`),
        makeCell(makeBadge(a.status))
      );
      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  function renderChanges(items) {
    const tbody = document.getElementById('changesTbody');
    const rows = (items || []).map((m) => {
      const tr = document.createElement('tr');
      tr.append(
        makeCell(`${m.kind} — ${m.title}`),
        makeCell(m.cveId ? `${m.cveId} (${m.severity})` : m.vendorName || 'CAB Change'),
        makeCell(m.evaluation && m.evaluation.compliant ? 'COMPLIANT' : (m.evaluation && m.evaluation.blockers.join('; ')) || ''),
        makeCell(makeBadge(m.status))
      );
      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  function renderIncidents(incidents) {
    const tbody = document.getElementById('incidentsTbody');
    const rows = (incidents || []).map((i) => {
      const tr = document.createElement('tr');
      tr.append(
        makeCell(`${i.category}: ${i.summary}`),
        makeCell(makeBadge(i.severity)),
        makeCell(i.ofcomNis2NotifiedAt ? 'NOTIFIED' : i.evaluation && i.evaluation.ofcomNis224hOverdue ? 'OVERDUE >24h' : 'OPEN'),
        makeCell(
          !i.involvesCpniOrLawfulIntercept
            ? 'N/A'
            : i.fccCpniNotifiedAt
            ? 'NOTIFIED'
            : i.evaluation && i.evaluation.fccCpni7dOverdue
            ? 'OVERDUE >7d'
            : 'PENDING'
        ),
        makeCell(i.emergencyCallingVerified ? 'VERIFIED' : 'UNVERIFIED'),
        makeCell(makeBadge(i.status))
      );
      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  function renderVendorsAndInvites(vendors, invites) {
    const vTbody = document.getElementById('vendorsTbody');
    const vRows = (vendors || []).map((v) => {
      const tr = document.createElement('tr');
      tr.append(
        makeCell(`${v.vendorName} — ${v.productLine}`),
        makeCell(`${v.isHighRiskVendor ? 'HRV' : 'TRUSTED'} / ${v.deployedInCore ? 'CORE' : 'RAN/EDGE'}`),
        makeCell(v.fccCoveredListCleared ? 'CLEARED' : 'PENDING'),
        makeCell(v.signedFirmwareSbom ? 'SIGNED' : 'MISSING'),
        makeCell(makeBadge(v.status))
      );
      return tr;
    });
    vTbody.replaceChildren(...vRows);

    const iTbody = document.getElementById('invitesTbody');
    const iRows = (invites || []).map((inv) => {
      const tr = document.createElement('tr');
      tr.append(
        makeCell(inv.inviteCode, 'mono'),
        makeCell(inv.portalRole),
        makeCell(inv.organization),
        makeCell(inv.networkId, 'mono'),
        makeCell(makeBadge(inv.status))
      );
      return tr;
    });
    iTbody.replaceChildren(...iRows);
  }

  function renderVaultAndAudit(vaultData, auditData) {
    const vTbody = document.getElementById('vaultTbody');
    const vRows = ((vaultData && vaultData.records) || []).map((r) => {
      const tr = document.createElement('tr');
      tr.append(
        makeCell(`${r.id} — ${r.title}`),
        makeCell(r.artifactType),
        makeCell(r.retentionUntil),
        makeCell(r.legalHold ? 'LEGAL HOLD' : 'STANDARD'),
        makeCell(r.sha256.slice(0, 16) + '…', 'mono')
      );
      return tr;
    });
    vTbody.replaceChildren(...vRows);

    const aTbody = document.getElementById('auditTbody');
    const entries = ((auditData && auditData.auditLog) || []).slice(-25).reverse();
    const aRows = entries.map((e) => {
      const tr = document.createElement('tr');
      tr.append(
        makeCell(e.seq),
        makeCell(e.ts, 'mono'),
        makeCell(e.action),
        makeCell(`${e.actorId} (${e.actorRole})`),
        makeCell(e.summary)
      );
      return tr;
    });
    aTbody.replaceChildren(...aRows);
  }

  async function syncAll() {
    try {
      const [overview, nodes, audits, changes, incidents, vendors, vault, audit] = await Promise.all([
        apiFetch('/api/overview'),
        apiFetch('/api/network-nodes'),
        apiFetch('/api/audits'),
        apiFetch('/api/change-patches'),
        apiFetch('/api/incidents'),
        apiFetch('/api/vendors'),
        apiFetch('/api/vault'),
        apiFetch('/api/audit'),
      ]);
      let invites = { invites: [] };
      try {
        invites = await apiFetch('/api/portal/invites');
      } catch {
        invites = { invites: [] };
      }

      renderKpis(overview);
      renderNetworks(overview);
      renderNodes(nodes.networkNodes);
      renderAudits(audits.complianceAudits);
      renderChanges(changes.changePatchItems);
      renderIncidents(incidents.incidents);
      renderVendorsAndInvites(vendors.vendors, invites.invites);
      renderVaultAndAudit(vault, audit);
      setStatus(`Synced TelcoSecForge (${overview.totalNetworks} networks • Exposure ${overview.totalExposureFormatted})`);
    } catch (err) {
      setStatus(`Sync error: ${err.message}`);
    }
  }

  document.getElementById('mainTabs').addEventListener('click', (ev) => {
    const btn = ev.target.closest('button[data-view]');
    if (!btn) return;
    const viewName = btn.getAttribute('data-view');
    document.querySelectorAll('#mainTabs button').forEach((b) => b.classList.remove('active'));
    btn.classList.add('active');
    document.querySelectorAll('section.view').forEach((sec) => sec.classList.remove('active'));
    const target = document.getElementById(`view-${viewName}`);
    if (target) target.classList.add('active');
  });

  document.getElementById('btnRefreshAll').addEventListener('click', syncAll);

  document.getElementById('btnRunRadar').addEventListener('click', async () => {
    try {
      const rep = await apiFetch('/api/radar/run', { method: 'POST', body: {} });
      setStatus(`Signed Carrier Posture Radar (${rep.kid}): ${rep.alertsCount} alerts • ${rep.totalExposureFormatted}`);
      await syncAll();
    } catch (err) {
      setStatus(`Radar error: ${err.message}`);
    }
  });

  document.getElementById('btnCreateNetwork').addEventListener('click', async () => {
    try {
      const out = await apiFetch('/api/networks', {
        method: 'POST',
        body: {
          name: document.getElementById('netName').value.trim(),
          operatorName: document.getElementById('netOperator').value.trim(),
          asn: document.getElementById('netAsn').value.trim(),
          plmnId: document.getElementById('netPlmn').value.trim(),
          regulatorId: document.getElementById('netRegId').value.trim(),
          telcoRegion: document.getElementById('netRegion').value,
        },
      });
      setStatus(`Registered network ${out.network.name} (${out.network.asn}) with ${out.controlsSeeded} mandatory controls`);
      await syncAll();
    } catch (err) {
      setStatus(`Register network failed: ${err.message}`);
    }
  });

  document.getElementById('btnExportNodesCsv').addEventListener('click', async () => {
    try {
      const csv = await apiFetch('/api/exports/nodes.csv');
      setStatus(`Exported Nodes CSV (${csv.split('\n').length} rows)`);
    } catch (err) {
      setStatus(`CSV export error: ${err.message}`);
    }
  });

  document.getElementById('btnExportIncidentsCsv').addEventListener('click', async () => {
    try {
      const csv = await apiFetch('/api/exports/incidents.csv');
      setStatus(`Exported Incidents CSV (${csv.split('\n').length} rows)`);
    } catch (err) {
      setStatus(`CSV export error: ${err.message}`);
    }
  });

  document.getElementById('btnRotateKek').addEventListener('click', async () => {
    try {
      const rot = await apiFetch('/api/vault/rotate-kek', { method: 'POST', body: {} });
      setStatus(`Rotated Vault KEK to ${rot.newKekId} (${rot.rewrapped} DEKs re-wrapped)`);
      await syncAll();
    } catch (err) {
      setStatus(`KEK rotation failed: ${err.message}`);
    }
  });

  document.getElementById('btnVerifyAudit').addEventListener('click', async () => {
    try {
      const ver = await apiFetch('/api/audit/verify');
      setStatus(`Audit Chain Verification: ${ver.valid ? 'VALID' : 'BROKEN'} (${ver.count} entries)`);
    } catch (err) {
      setStatus(`Audit verify failed: ${err.message}`);
    }
  });

  syncAll();
})();
