'use strict';

(function () {
  const $ = (id) => document.getElementById(id);

  function setStatus(msg) {
    const el = $('statusBanner');
    if (el) el.textContent = msg;
  }

  function getApiKey() {
    return ($('apiKeyInput') && $('apiKeyInput').value.trim()) || '';
  }

  function getEsigPin() {
    return ($('esigPinInput') && $('esigPinInput').value.trim()) || '';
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

  function createCell(text, className) {
    const td = document.createElement('td');
    if (className) td.className = className;
    td.textContent = text === undefined || text === null ? '' : String(text);
    return td;
  }

  function createBadge(text, variant) {
    const span = document.createElement('span');
    span.className = `badge ${variant}`;
    span.textContent = text;
    return span;
  }

  function renderKpis(overview) {
    const grid = $('kpiGrid');
    const items = [
      ['Port Terminals', String(overview.totalTerminals)],
      ['MTSA / NIS2 Cleared', `${overview.terminalsPassed} PASS / ${overview.terminalsBlocked} BLOCKED`],
      ['STS Cranes & OT Assets', `${overview.totalOtAssets} (${overview.restrictedOemCranesCount} Restricted OEM)`],
      ['Open Cyber Incidents', String(overview.openIncidentsCount)],
      ['Berth + Penalty Exposure', overview.totalExposureFormatted || '$0.00'],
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

  function renderTerminals(terminals) {
    const tbody = $('terminalsTbody');
    const rows = (terminals || []).map((t) => {
      const tr = document.createElement('tr');
      const g = t.gate || {};
      tr.append(
        createCell(`${t.name} (${t.unLocode} / ${t.mtsaFacilityId})`),
        createCell(`${t.tier} • ${t.portRegion}`),
        createCell(`${Number(t.annualTeu || 0).toLocaleString()} TEU / ${t.stsCraneCount} STS`),
        createCell(`${g.controlsPassed || 0}/${g.controlsTotal || 12}`)
      );
      const tdGate = document.createElement('td');
      tdGate.append(createBadge(g.decision || 'UNKNOWN', g.decision === 'PASS' ? 'pass' : 'blocked'));
      tr.append(tdGate);
      tr.append(createCell(t.financialExposure ? t.financialExposure.totalExposureFormatted : '$0.00', 'mono'));

      const tdAct = document.createElement('td');
      const btnCert = document.createElement('button');
      btnCert.type = 'button';
      btnCert.textContent = 'Certify PSTM1';
      btnCert.addEventListener('click', async () => {
        try {
          await api('POST', `/api/terminals/${encodeURIComponent(t.id)}/certify`, {
            esigPin: getEsigPin(),
            signatureMeaning: 'MTSA_NIS2_TERMINAL_CERTIFIED',
          });
          setStatus(`Certified ${t.name} (${t.unLocode}) with Ed25519 PSTM1.`);
          await refreshAll();
        } catch (err) {
          setStatus(`Certification failed: ${err.message}`);
        }
      });

      const btnHtml = document.createElement('button');
      btnHtml.type = 'button';
      btnHtml.className = 'secondary';
      btnHtml.textContent = 'Dossier HTML';
      btnHtml.addEventListener('click', async () => {
        try {
          const html = await api('GET', `/api/terminals/${encodeURIComponent(t.id)}/dossier.html`);
          const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
          const url = URL.createObjectURL(blob);
          window.open(url, '_blank', 'noopener');
        } catch (err) {
          setStatus(`Dossier export failed: ${err.message}`);
        }
      });
      tdAct.append(btnCert, document.createTextNode(' '), btnHtml);
      tr.append(tdAct);
      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  function renderAssets(assets) {
    const tbody = $('assetsTbody');
    const rows = (assets || []).map((a) => {
      const tr = document.createElement('tr');
      tr.append(
        createCell(a.name),
        createCell(a.assetClass, 'mono'),
        createCell(`${a.vendorName}${a.restrictedOemCrane ? ' [RESTRICTED OEM]' : ''}`),
        createCell(a.externalModemDisabled ? 'MODEM DISABLED' : 'MODEM ACTIVE'),
        createCell(a.itOtDmzSegmented && a.mfaEnforced ? 'DMZ + MFA OK' : 'GAP DETECTED')
      );
      const tdSt = document.createElement('td');
      tdSt.append(createBadge(a.approvalStatus, a.approvalStatus === 'APPROVED' ? 'pass' : 'warn'));
      tr.append(tdSt);
      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  function renderAudits(audits) {
    const tbody = $('auditsTbody');
    const rows = (audits || []).map((a) => {
      const tr = document.createElement('tr');
      tr.append(
        createCell(`${a.stage}: ${a.title}`),
        createCell(`${a.cysoDesignated ? 'CySO OK' : 'NO CySO'} / ${a.networkDiagramCurrent ? 'Diagram OK' : 'Stale'}`),
        createCell(`${a.kevPatchedWithin14Days ? '14d KEV OK' : 'KEV Breached'} / ${a.offlineImmutableBackupVerified ? 'Backup OK' : 'Unverified'}`),
        createCell(`${a.daysSinceLastCyberDrill}d`),
        createCell(String(a.unmitigatedCriticalCotpFindings || 0))
      );
      const tdSt = document.createElement('td');
      tdSt.append(createBadge(a.approvalStatus, a.approvalStatus === 'APPROVED' ? 'pass' : 'warn'));
      tr.append(tdSt);
      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  function renderChanges(changes) {
    const tbody = $('changesTbody');
    const rows = (changes || []).map((c) => {
      const tr = document.createElement('tr');
      tr.append(
        createCell(`${c.changeType}: ${c.title}`),
        createCell(`${c.cveId} (${c.severity})`, 'mono'),
        createCell(`${c.patchAgeDays}d / ${c.plcRollbackPlanVerified ? 'Rollback Ready' : 'No Rollback'}`)
      );
      const tdSt = document.createElement('td');
      tdSt.append(createBadge(c.approvalStatus, c.approvalStatus === 'APPROVED' ? 'pass' : 'warn'));
      tr.append(tdSt);
      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  function renderIncidents(incidents) {
    const tbody = $('incidentsTbody');
    const rows = (incidents || []).map((i) => {
      const tr = document.createElement('tr');
      const cl = i.clocks || {};
      tr.append(
        createCell(`${i.category}: ${i.title}`),
        createCell(`${i.severity} / ${i.marsecLevel}`),
        createCell(cl.nrcStatus || 'PENDING'),
        createCell(cl.cisaNis24hStatus || 'PENDING'),
        createCell(i.berthOperationsSafe ? 'SAFE' : 'HOLD')
      );
      const tdSt = document.createElement('td');
      tdSt.append(createBadge(i.status, i.status === 'CLOSED' ? 'pass' : 'blocked'));
      tr.append(tdSt);
      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  function renderVendorsAndInvites(vendors, invites) {
    const vTbody = $('vendorsTbody');
    const vRows = (vendors || []).map((v) => {
      const tr = document.createElement('tr');
      tr.append(
        createCell(v.vendorName),
        createCell(v.equipmentScope),
        createCell(v.marsec1054Mitigated ? 'VERIFIED' : 'PENDING')
      );
      const tdSt = document.createElement('td');
      tdSt.append(createBadge(v.approvalStatus, v.approvalStatus === 'APPROVED' ? 'pass' : 'warn'));
      tr.append(tdSt);
      return tr;
    });
    vTbody.replaceChildren(...vRows);

    const iTbody = $('invitesTbody');
    const iRows = (invites || []).map((inv) => {
      const tr = document.createElement('tr');
      tr.append(
        createCell(inv.inviteCode, 'mono'),
        createCell(inv.portalRole),
        createCell(inv.organization),
        createCell(inv.terminalId, 'mono')
      );
      const tdSt = document.createElement('td');
      tdSt.append(createBadge(inv.status, inv.status === 'ACTIVE' ? 'pass' : 'blocked'));
      tr.append(tdSt);
      return tr;
    });
    iTbody.replaceChildren(...iRows);
  }

  function renderVaultAndAudit(vaultData, auditData) {
    const vTbody = $('vaultTbody');
    const vRows = ((vaultData && vaultData.records) || []).map((r) => {
      const tr = document.createElement('tr');
      tr.append(
        createCell(`${r.title} (${r.artifactType})`),
        createCell(r.terminalId, 'mono'),
        createCell((r.sha256 || '').slice(0, 16) + '...', 'mono'),
        createCell(`${r.retentionMonths}m • Hold: ${r.legalHold ? 'ON' : 'OFF'}`)
      );
      const tdSt = document.createElement('td');
      tdSt.append(createBadge(r.shredded ? 'SHREDDED' : 'ENCRYPTED', r.shredded ? 'blocked' : 'pass'));
      tr.append(tdSt);
      return tr;
    });
    vTbody.replaceChildren(...vRows);

    const summary = $('auditChainSummary');
    if (auditData && auditData.verification) {
      summary.textContent = `Chain Valid: ${auditData.verification.valid} | Total Entries: ${auditData.verification.count} | Head SHA-256: ${auditData.verification.headHash || ''}`;
    }
    const aTbody = $('auditTbody');
    const aRows = ((auditData && auditData.entries) || []).slice(0, 30).map((e) => {
      const tr = document.createElement('tr');
      tr.append(
        createCell(String(e.seq), 'mono'),
        createCell(e.ts, 'mono'),
        createCell(e.action, 'mono'),
        createCell(`${e.actorId} (${e.actorRole})`),
        createCell(e.summary)
      );
      return tr;
    });
    aTbody.replaceChildren(...aRows);
  }

  async function downloadCsv(route, filename) {
    const res = await fetch(route, { headers: { 'X-API-Key': getApiKey() } });
    if (!res.ok) throw new Error(`CSV download failed (${res.status})`);
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  async function refreshAll() {
    try {
      const [overview, assets, audits, changes, incidents, vendors, vault, auditLog] = await Promise.all([
        api('GET', '/api/overview'),
        api('GET', '/api/ot-assets'),
        api('GET', '/api/audits'),
        api('GET', '/api/change-patches'),
        api('GET', '/api/incidents'),
        api('GET', '/api/crane-vendors'),
        api('GET', '/api/vault'),
        api('GET', '/api/audit-log'),
      ]);
      let invites = [];
      try {
        const invRes = await api('GET', '/api/portal-invites');
        invites = invRes.invites || [];
      } catch {
        invites = [];
      }
      renderKpis(overview);
      renderTerminals(overview.terminals);
      renderAssets(assets.otAssets);
      renderAudits(audits.audits);
      renderChanges(changes.changePatches);
      renderIncidents(incidents.incidents);
      renderVendorsAndInvites(vendors.craneVendors, invites);
      renderVaultAndAudit(vault, auditLog);
      setStatus(`Synced ${overview.totalTerminals} port terminals (${overview.terminalsPassed} PASS, ${overview.terminalsBlocked} BLOCKED).`);
    } catch (err) {
      setStatus(`Sync error: ${err.message}`);
    }
  }

  function setupListeners() {
    const tabs = $('mainTabs');
    tabs.querySelectorAll('button[data-view]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const target = btn.getAttribute('data-view');
        tabs.querySelectorAll('button').forEach((b) => b.classList.remove('active'));
        btn.classList.add('active');
        document.querySelectorAll('section.view').forEach((sec) => {
          sec.classList.toggle('active', sec.id === `view-${target}`);
        });
      });
    });

    $('btnRefreshAll').addEventListener('click', refreshAll);

    $('btnRunRadar').addEventListener('click', async () => {
      try {
        const res = await api('POST', '/api/radar/run', {});
        setStatus(`Signed Port Posture Radar PSPR1 generated (${res.radar.runId}).`);
        await refreshAll();
      } catch (err) {
        setStatus(`Radar error: ${err.message}`);
      }
    });

    $('btnCreateTerminal').addEventListener('click', async () => {
      try {
        await api('POST', '/api/terminals', {
          name: $('termName').value,
          operatorName: $('termOperator').value,
          unLocode: $('termLocode').value,
          mtsaFacilityId: $('termFacilityId').value,
          annualTeu: Number($('termTeu').value || 250000),
          stsCraneCount: Number($('termCranes').value || 4),
          portRegion: $('termRegion').value,
        });
        setStatus('Registered new maritime port terminal.');
        await refreshAll();
      } catch (err) {
        setStatus(`Terminal registration error: ${err.message}`);
      }
    });

    $('btnExportAssetsCsv').addEventListener('click', () => {
      downloadCsv('/api/exports/ot-assets.csv', 'portsecforge-ot-assets.csv').catch((e) => setStatus(e.message));
    });

    $('btnExportIncidentsCsv').addEventListener('click', () => {
      downloadCsv('/api/exports/incidents.csv', 'portsecforge-incidents.csv').catch((e) => setStatus(e.message));
    });

    $('btnRotateKek').addEventListener('click', async () => {
      try {
        const res = await api('POST', '/api/vault/rotate-kek', {});
        setStatus(`Vault KEK rotated to ${res.newKekId} (${res.rewrapped} DEKs rewrapped).`);
        await refreshAll();
      } catch (err) {
        setStatus(`KEK rotation failed: ${err.message}`);
      }
    });

    $('btnRotateJwks').addEventListener('click', async () => {
      try {
        const res = await api('POST', '/api/keys/rotate', {});
        setStatus(`Ed25519 JWKS rotated to ${res.activeKid}.`);
        await refreshAll();
      } catch (err) {
        setStatus(`JWKS rotation failed: ${err.message}`);
      }
    });
  }

  setupListeners();
  refreshAll();
})();
