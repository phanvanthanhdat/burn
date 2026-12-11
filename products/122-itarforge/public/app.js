'use strict';

(function () {
  const $ = (id) => document.getElementById(id);
  const setStatus = (msg) => { const el = $('statusBanner'); if (el) el.textContent = msg; };
  const getApiKey = () => ($('apiKeyInput') && $('apiKeyInput').value.trim()) || '';
  const getEsigPin = () => ($('esigPinInput') && $('esigPinInput').value.trim()) || '';

  async function api(method, path, body) {
    const headers = { 'X-API-Key': getApiKey() };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(path, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined });
    const text = await res.text();
    let json = null;
    try { json = JSON.parse(text); } catch { json = null; }
    if (!res.ok) throw new Error((json && json.error) || `HTTP ${res.status}`);
    return json !== null ? json : text;
  }

  function cell(text, cls) {
    const td = document.createElement('td');
    if (cls) td.className = cls;
    td.textContent = text === undefined || text === null ? '' : String(text);
    return td;
  }

  function badge(text, variant) {
    const s = document.createElement('span');
    s.className = `badge ${variant}`;
    s.textContent = text;
    return s;
  }

  async function downloadCsv(route, filename) {
    const res = await fetch(route, { headers: { 'X-API-Key': getApiKey() } });
    if (!res.ok) throw new Error(`CSV download failed (${res.status})`);
    const url = URL.createObjectURL(await res.blob());
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  function renderAll(overview, enclaves, audits, deemed, incidents, vendors, invites, vault, auditLog) {
    const kpis = [
      ['Export Programs', String(overview.totalPrograms)],
      ['ITAR / EAR Cleared', `${overview.programsPassed} PASS / ${overview.programsBlocked} BLOCKED`],
      ['US Sovereign Enclaves', String(overview.totalEnclaves)],
      ['Open VSD Incidents', String(overview.openIncidentsCount)],
      ['Statutory Penalty Exposure', overview.totalExposureFormatted || '$0.00'],
    ];
    $('kpiGrid').replaceChildren(...kpis.map(([l, v]) => {
      const c = document.createElement('div'); c.className = 'kpi-card';
      const a = document.createElement('div'); a.className = 'kpi-label'; a.textContent = l;
      const b = document.createElement('div'); b.className = 'kpi-value'; b.textContent = v;
      c.append(a, b); return c;
    }));

    $('programsTbody').replaceChildren(...(overview.programs || []).map((p) => {
      const tr = document.createElement('tr');
      const g = p.gate || {};
      tr.append(
        cell(`${p.name} (${p.classificationCode} / ${p.ddtcRegistrantCode} / ${p.cageCode})`),
        cell(`${p.tier} • ${p.divisionScope}`),
        cell(`${g.controlsPassed || 0}/${g.controlsTotal || 12}`)
      );
      const tdG = document.createElement('td');
      tdG.append(badge(g.decision || 'UNKNOWN', g.decision === 'PASS' ? 'pass' : 'blocked'));
      tr.append(tdG, cell(p.financialExposure ? p.financialExposure.totalExposureFormatted : '$0.00', 'mono'));
      const tdAct = document.createElement('td');
      const bCert = document.createElement('button');
      bCert.type = 'button';
      bCert.textContent = 'Certify ITPR1';
      bCert.addEventListener('click', async () => {
        try {
          await api('POST', `/api/programs/${encodeURIComponent(p.id)}/certify`, { esigPin: getEsigPin(), signatureMeaning: 'ITAR_EAR_PROGRAM_CERTIFIED' });
          setStatus(`Certified ${p.name} with Ed25519 ITPR1.`);
          await refreshAll();
        } catch (err) { setStatus(`Certification failed: ${err.message}`); }
      });
      const bHtml = document.createElement('button');
      bHtml.type = 'button';
      bHtml.className = 'secondary';
      bHtml.textContent = 'Dossier HTML';
      bHtml.addEventListener('click', async () => {
        try {
          const html = await api('GET', `/api/programs/${encodeURIComponent(p.id)}/dossier.html`);
          window.open(URL.createObjectURL(new Blob([html], { type: 'text/html;charset=utf-8' })), '_blank', 'noopener');
        } catch (err) { setStatus(`Dossier failed: ${err.message}`); }
      });
      tdAct.append(bCert, document.createTextNode(' '), bHtml);
      tr.append(tdAct);
      return tr;
    }));

    $('enclavesTbody').replaceChildren(...(enclaves.enclaves || []).map((e) => {
      const tr = document.createElement('tr');
      tr.append(cell(e.name), cell(e.hostingPlatform, 'mono'), cell(e.usPersonSysAdminsOnly ? 'YES' : 'NO'), cell(e.fips1403Encrypted ? 'YES' : 'NO'), cell(e.zero1261Access ? 'BLOCKED' : 'EXPOSED'));
      const td = document.createElement('td'); td.append(badge(e.approvalStatus, e.approvalStatus === 'APPROVED' ? 'pass' : 'warn'));
      tr.append(td); return tr;
    }));

    $('auditsTbody').replaceChildren(...(audits.audits || []).map((a) => {
      const tr = document.createElement('tr');
      tr.append(cell(a.title), cell(`${a.empoweredOfficialDesignated ? 'EO OK' : 'NO EO'} / ${a.jurisdictionMatrixCurrent ? 'Matrix OK' : 'Stale'}`), cell(a.foreignPersonSegregationVerified ? 'VERIFIED' : 'GAP'), cell(`${a.daysSinceLastTrainingAudit}d`), cell(String(a.open1261Findings || 0)));
      const td = document.createElement('td'); td.append(badge(a.approvalStatus, a.approvalStatus === 'APPROVED' ? 'pass' : 'warn'));
      tr.append(td); return tr;
    }));

    $('deemedTbody').replaceChildren(...(deemed.deemedExports || []).map((d) => {
      const tr = document.createElement('tr');
      tr.append(cell(d.personName), cell(d.nationalityCountryCode, 'mono'), cell(d.verifiedUsPerson ? 'US PERSON' : 'FOREIGN'), cell(d.validLicenseOrTaaRef || 'NONE', 'mono'));
      const td = document.createElement('td'); td.append(badge(d.approvalStatus, d.approvalStatus === 'APPROVED' ? 'pass' : 'warn'));
      tr.append(td); return tr;
    }));

    $('incidentsTbody').replaceChildren(...(incidents.incidents || []).map((i) => {
      const tr = document.createElement('tr');
      const cl = i.clocks || {};
      tr.append(cell(`${i.category}: ${i.title}`), cell(i.severity), cell(cl.ddtcInitialStatus || 'PENDING'), cell(cl.full60dVsdStatus || 'PENDING'), cell(i.enclaveContained ? 'YES' : 'NO'));
      const td = document.createElement('td'); td.append(badge(i.status, i.status === 'CLOSED' ? 'pass' : 'blocked'));
      tr.append(td); return tr;
    }));

    $('vendorsTbody').replaceChildren(...(vendors.defenseVendors || []).map((v) => {
      const tr = document.createElement('tr');
      tr.append(cell(v.vendorName), cell(`${v.ddtcCode} / ${v.cageCode}`, 'mono'), cell(v.ddtcRegisteredVerified ? 'YES' : 'NO'));
      const td = document.createElement('td'); td.append(badge(v.approvalStatus, v.approvalStatus === 'APPROVED' ? 'pass' : 'warn'));
      tr.append(td); return tr;
    }));

    $('invitesTbody').replaceChildren(...invites.map((inv) => {
      const tr = document.createElement('tr');
      tr.append(cell(inv.inviteCode, 'mono'), cell(inv.portalRole), cell(inv.organization), cell(inv.programId, 'mono'));
      const td = document.createElement('td'); td.append(badge(inv.status, inv.status === 'ACTIVE' ? 'pass' : 'blocked'));
      tr.append(td); return tr;
    }));

    $('vaultTbody').replaceChildren(...((vault && vault.records) || []).map((r) => {
      const tr = document.createElement('tr');
      tr.append(cell(`${r.title} (${r.artifactType})`), cell(r.programId, 'mono'), cell((r.sha256 || '').slice(0, 16) + '...', 'mono'), cell(`${r.retentionMonths}m • Hold: ${r.legalHold ? 'ON' : 'OFF'}`));
      const td = document.createElement('td'); td.append(badge(r.shredded ? 'SHREDDED' : 'ENCRYPTED', r.shredded ? 'blocked' : 'pass'));
      tr.append(td); return tr;
    }));

    if (auditLog && auditLog.verification) {
      $('auditChainSummary').textContent = `Chain Valid: ${auditLog.verification.valid} | Entries: ${auditLog.verification.count} | Head SHA-256: ${auditLog.verification.headHash || ''}`;
    }
    $('auditTbody').replaceChildren(...((auditLog && auditLog.entries) || []).slice(0, 30).map((e) => {
      const tr = document.createElement('tr');
      tr.append(cell(String(e.seq), 'mono'), cell(e.ts, 'mono'), cell(e.action, 'mono'), cell(`${e.actorId} (${e.actorRole})`), cell(e.summary));
      return tr;
    }));
  }

  async function refreshAll() {
    try {
      const [overview, enclaves, audits, deemed, incidents, vendors, vault, auditLog] = await Promise.all([
        api('GET', '/api/overview'),
        api('GET', '/api/enclaves'),
        api('GET', '/api/audits'),
        api('GET', '/api/deemed-exports'),
        api('GET', '/api/incidents'),
        api('GET', '/api/defense-vendors'),
        api('GET', '/api/vault'),
        api('GET', '/api/audit-log'),
      ]);
      let invites = [];
      try { invites = (await api('GET', '/api/portal-invites')).invites || []; } catch { invites = []; }
      renderAll(overview, enclaves, audits, deemed, incidents, vendors, invites, vault, auditLog);
      setStatus(`Synced ${overview.totalPrograms} export programs (${overview.programsPassed} PASS, ${overview.programsBlocked} BLOCKED).`);
    } catch (err) { setStatus(`Sync error: ${err.message}`); }
  }

  $('mainTabs').querySelectorAll('button[data-view]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = btn.getAttribute('data-view');
      $('mainTabs').querySelectorAll('button').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      document.querySelectorAll('section.view').forEach((s) => s.classList.toggle('active', s.id === `view-${target}`));
    });
  });

  $('btnRefreshAll').addEventListener('click', refreshAll);
  $('btnRunRadar').addEventListener('click', async () => {
    try { const r = await api('POST', '/api/radar/run', {}); setStatus(`Export Radar ITRD1 signed (${r.radar.runId}).`); await refreshAll(); } catch (e) { setStatus(e.message); }
  });
  $('btnCreateProgram').addEventListener('click', async () => {
    try {
      await api('POST', '/api/programs', {
        name: $('prgName').value, contractorName: $('prgContractor').value, ddtcRegistrantCode: $('prgDdtc').value,
        classificationCode: $('prgClass').value, cageCode: $('prgCage').value, divisionScope: $('prgDivision').value,
      });
      setStatus('Registered export-controlled program.');
      await refreshAll();
    } catch (e) { setStatus(e.message); }
  });
  $('btnExportEnclavesCsv').addEventListener('click', () => downloadCsv('/api/exports/enclaves.csv', 'itarforge-enclaves.csv').catch((e) => setStatus(e.message)));
  $('btnExportIncidentsCsv').addEventListener('click', () => downloadCsv('/api/exports/incidents.csv', 'itarforge-incidents.csv').catch((e) => setStatus(e.message)));
  $('btnRotateKek').addEventListener('click', async () => {
    try { const r = await api('POST', '/api/vault/rotate-kek', {}); setStatus(`Vault KEK rotated to ${r.newKekId}.`); await refreshAll(); } catch (e) { setStatus(e.message); }
  });
  $('btnRotateJwks').addEventListener('click', async () => {
    try { const r = await api('POST', '/api/keys/rotate', {}); setStatus(`Ed25519 JWKS rotated to ${r.activeKid}.`); await refreshAll(); } catch (e) { setStatus(e.message); }
  });

  refreshAll();
})();
