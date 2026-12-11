'use strict';

(function initEidasForgeStudio() {
  const apiKeySelect = document.getElementById('apiKeySelect');
  const statusBanner = document.getElementById('statusBanner');
  let currentFreezeState = false;

  function getApiKey() {
    return apiKeySelect ? apiKeySelect.value : 'eidas_adm_demo_001';
  }

  function setStatus(msg) {
    if (statusBanner) statusBanner.textContent = msg;
  }

  function clearEl(el) {
    while (el && el.firstChild) el.removeChild(el.firstChild);
  }

  function makeCell(text) {
    const td = document.createElement('td');
    td.textContent = text === null || text === undefined ? '' : String(text);
    return td;
  }

  function makeBadge(text, level) {
    const span = document.createElement('span');
    span.className = `badge badge-${level}`;
    span.textContent = text;
    return span;
  }

  async function api(method, url, body) {
    const opts = {
      method,
      headers: { 'X-API-Key': getApiKey() },
    };
    if (body !== undefined) {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(url, opts);
    const contentType = res.headers.get('content-type') || '';
    if (contentType.includes('application/json')) {
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      return data;
    }
    const text = await res.text();
    if (!res.ok) throw new Error(text || `HTTP ${res.status}`);
    return text;
  }

  // Tab switching
  const tabBtns = document.querySelectorAll('.tab-btn');
  const panels = document.querySelectorAll('.view-panel');
  tabBtns.forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = btn.getAttribute('data-tab');
      tabBtns.forEach((b) => b.classList.remove('active'));
      panels.forEach((p) => p.classList.remove('active'));
      btn.classList.add('active');
      const panel = document.getElementById(`view-${target}`);
      if (panel) panel.classList.add('active');
    });
  });

  async function loadOverview() {
    const data = await api('GET', '/api/overview');
    currentFreezeState = Boolean(data.supervisoryFreeze);
    const kpiGrid = document.getElementById('kpiGrid');
    clearEl(kpiGrid);
    const kpis = [
      ['Posture Score', `${data.postureScorePct}%`],
      ['Relying Parties Passing', `${data.passingRps} / ${data.totalRps}`],
      ['Compliant EU LOTL QTSPs', `${data.compliantQtsps} / ${data.totalQtsps}`],
      ['Wallet Verifications', `${data.validVerifications} / ${data.totalVerifications} (${data.verificationPassPct}%)`],
      ['Valid QES / QSeal', `${data.validQesValidations} / ${data.totalQesValidations}`],
      ['Open Art. 19a Incidents', String(data.openIncidents)],
      ['7-Yr Vault Docs', String(data.vaultDocuments)],
      ['Supervisory Freeze', data.supervisoryFreeze ? 'ACTIVE' : 'CLEAR'],
    ];
    for (const [label, value] of kpis) {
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
      kpiGrid.appendChild(card);
    }

    const tbody = document.getElementById('overviewGatesBody');
    clearEl(tbody);
    for (const g of data.gates || []) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(g.eudiRpId));
      tr.appendChild(makeCell(g.name));
      tr.appendChild(makeCell(g.memberState));
      tr.appendChild(makeCell(g.sector));
      tr.appendChild(makeCell(g.mandatoryAcceptance ? 'YES' : 'VOLUNTARY'));
      const tdDec = document.createElement('td');
      tdDec.appendChild(makeBadge(g.decision, g.decision === 'PASS' ? 'ok' : 'danger'));
      tr.appendChild(tdDec);
      tr.appendChild(makeCell((g.blockers || []).map((b) => b.code).join(', ') || 'None'));
      tbody.appendChild(tr);
    }
  }

  async function loadRps() {
    const data = await api('GET', '/api/rps');
    const tbody = document.getElementById('rpsTableBody');
    clearEl(tbody);
    for (const rp of data.relyingParties || []) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(rp.id));
      tr.appendChild(makeCell(rp.eudiRpId));
      tr.appendChild(makeCell(rp.name));
      tr.appendChild(makeCell(rp.memberState));
      tr.appendChild(makeCell(rp.purpose));
      tr.appendChild(makeCell(rp.registrationStatus));
      const tdGate = document.createElement('td');
      const dec = rp.gate ? rp.gate.decision : 'UNKNOWN';
      tdGate.appendChild(makeBadge(dec, dec === 'PASS' ? 'ok' : 'danger'));
      tr.appendChild(tdGate);

      const tdAct = document.createElement('td');
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'secondary';
      btn.textContent = rp.registrationStatus === 'CERTIFIED' ? 'Check Gate' : 'Certify (EDRP1)';
      btn.addEventListener('click', async () => {
        try {
          if (rp.registrationStatus === 'CERTIFIED') {
            const g = await api('GET', `/api/rps/${rp.id}/eidas-gate`);
            setStatus(`Gate for ${rp.eudiRpId}: ${g.decision} (${g.blockerCount} blockers)`);
          } else {
            await api('POST', `/api/rps/${rp.id}/certify`, { notes: 'Certified via Command Studio' });
            setStatus(`Certified Relying Party ${rp.eudiRpId} (EDRP1 issued)`);
            await refreshAll();
          }
        } catch (err) {
          setStatus(`Error: ${err.message}`);
        }
      });
      tdAct.appendChild(btn);
      tr.appendChild(tdAct);
      tbody.appendChild(tr);
    }
  }

  async function loadVerifications() {
    const data = await api('GET', '/api/verifications');
    const tbody = document.getElementById('verificationsTableBody');
    clearEl(tbody);
    for (const v of data.verifications || []) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(v.id));
      tr.appendChild(makeCell(v.rpId));
      tr.appendChild(makeCell(v.format));
      const tdVal = document.createElement('td');
      tdVal.appendChild(makeBadge(v.valid ? 'PASS' : 'FAIL', v.valid ? 'ok' : 'danger'));
      tr.appendChild(tdVal);
      tr.appendChild(makeCell(v.loa));
      tr.appendChild(makeCell((v.disclosedClaimNames || []).join(', ')));
      tr.appendChild(makeCell(v.holderBindingVerified ? 'YES' : 'NO'));
      tr.appendChild(makeCell(v.verifiedAt));
      tbody.appendChild(tr);
    }
  }

  async function loadQtspsAndQes() {
    const [qData, qesData] = await Promise.all([
      api('GET', '/api/qtsps'),
      api('GET', '/api/qes-validations'),
    ]);
    const qtspBody = document.getElementById('qtspsTableBody');
    clearEl(qtspBody);
    for (const q of qData.qtsps || []) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(q.id));
      tr.appendChild(makeCell(q.name));
      tr.appendChild(makeCell(q.memberState));
      tr.appendChild(makeCell(q.serviceType));
      tr.appendChild(makeCell(q.qualifiedStatus));
      tr.appendChild(makeCell(q.cabAuditExpiresAt));
      const tdAct = document.createElement('td');
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'secondary';
      btn.textContent = q.certification ? 'Certified' : 'Certify (EDQT1)';
      btn.disabled = Boolean(q.certification);
      btn.addEventListener('click', async () => {
        try {
          await api('POST', `/api/qtsps/${q.id}/certify`, { notes: 'Verified in EU LOTL' });
          setStatus(`Certified QTSP ${q.name} (EDQT1)`);
          await refreshAll();
        } catch (err) {
          setStatus(`Error: ${err.message}`);
        }
      });
      tdAct.appendChild(btn);
      tr.appendChild(tdAct);
      qtspBody.appendChild(tr);
    }

    const qesBody = document.getElementById('qesTableBody');
    clearEl(qesBody);
    for (const r of qesData.qesValidations || []) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(r.id));
      tr.appendChild(makeCell(r.documentName));
      tr.appendChild(makeCell(r.signatureFormat));
      tr.appendChild(makeCell(r.signatureLevel));
      const tdStat = document.createElement('td');
      tdStat.appendChild(makeBadge(r.etsiStatus, r.valid ? 'ok' : 'danger'));
      tr.appendChild(tdStat);
      tr.appendChild(makeCell(r.legalEquivalence));
      qesBody.appendChild(tr);
    }
  }

  async function loadGovernance() {
    const [incData, wavData] = await Promise.all([
      api('GET', '/api/incidents'),
      api('GET', '/api/waivers'),
    ]);
    const incBody = document.getElementById('incidentsTableBody');
    clearEl(incBody);
    for (const i of incData.incidents || []) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(i.id));
      tr.appendChild(makeCell(i.memberState));
      tr.appendChild(makeCell(i.title));
      tr.appendChild(makeCell(i.severity));
      tr.appendChild(makeCell(i.sla ? i.sla.status : ''));
      tr.appendChild(makeCell(i.status));
      const tdAct = document.createElement('td');
      if (i.status === 'OPEN') {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'secondary';
        btn.textContent = 'Close (EDIN1)';
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/incidents/${i.id}/close`, { remediationSummary: 'Verified & closed in Studio' });
            setStatus(`Closed incident ${i.id} (EDIN1 issued)`);
            await refreshAll();
          } catch (err) {
            setStatus(`Error: ${err.message}`);
          }
        });
        tdAct.appendChild(btn);
      }
      tr.appendChild(tdAct);
      incBody.appendChild(tr);
    }

    const wavBody = document.getElementById('waiversTableBody');
    clearEl(wavBody);
    for (const w of wavData.waivers || []) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(w.id));
      tr.appendChild(makeCell(w.rpId));
      tr.appendChild(makeCell(w.waiverType));
      tr.appendChild(makeCell(w.status));
      tr.appendChild(makeCell(w.expiresAt));
      const tdAct = document.createElement('td');
      if (w.status === 'PENDING') {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'secondary';
        btn.textContent = 'Approve (EDWA1)';
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/waivers/${w.id}/approve`, {});
            setStatus(`Approved waiver ${w.id} (EDWA1 issued)`);
            await refreshAll();
          } catch (err) {
            setStatus(`Error: ${err.message}`);
          }
        });
        tdAct.appendChild(btn);
      }
      tr.appendChild(tdAct);
      wavBody.appendChild(tr);
    }
  }

  async function loadVaultAndPortal() {
    const vData = await api('GET', '/api/vault');
    const vBody = document.getElementById('vaultTableBody');
    clearEl(vBody);
    for (const d of vData.documents || []) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(d.id));
      tr.appendChild(makeCell(d.rpId));
      tr.appendChild(makeCell(d.memberState));
      tr.appendChild(makeCell(d.title));
      tr.appendChild(makeCell(`v${d.kekVersionAtWrite}`));
      tr.appendChild(makeCell(d.legalHold ? 'HOLD' : 'NONE'));
      tr.appendChild(makeCell(d.status));
      vBody.appendChild(tr);
    }

    try {
      const pData = await api('GET', '/api/portal/invites');
      const pBody = document.getElementById('portalInvitesTableBody');
      clearEl(pBody);
      for (const inv of pData.invites || []) {
        const tr = document.createElement('tr');
        tr.appendChild(makeCell(inv.id));
        tr.appendChild(makeCell(inv.rpId));
        tr.appendChild(makeCell(inv.portalRole));
        tr.appendChild(makeCell(inv.recipientName));
        tr.appendChild(makeCell(inv.status));
        const tdAct = document.createElement('td');
        if (inv.status === 'ACTIVE') {
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.className = 'danger';
          btn.textContent = 'Revoke';
          btn.addEventListener('click', async () => {
            try {
              await api('POST', '/api/portal/revoke', { inviteId: inv.id });
              setStatus(`Revoked portal invite ${inv.id}`);
              await refreshAll();
            } catch (err) {
              setStatus(`Error: ${err.message}`);
            }
          });
          tdAct.appendChild(btn);
        }
        tr.appendChild(tdAct);
        pBody.appendChild(tr);
      }
    } catch {
      // Role without portal:admin permission
    }
  }

  async function loadWebhooksAndAudit() {
    try {
      const whData = await api('GET', '/api/webhooks');
      const el = document.getElementById('webhooksList');
      if (el) el.textContent = JSON.stringify(whData.webhooks || [], null, 2);
    } catch {
      // Role without webhooks:read permission
    }
    const aData = await api('GET', '/api/audit');
    const summary = document.getElementById('auditChainSummary');
    if (summary) {
      summary.textContent = `SHA-256 Audit Chain: ${aData.chain.valid ? 'VERIFIED' : 'BROKEN'} (${aData.chain.count} entries)`;
    }
    const aBody = document.getElementById('auditTableBody');
    clearEl(aBody);
    for (const e of aData.entries || []) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(e.seq));
      tr.appendChild(makeCell(e.timestamp));
      tr.appendChild(makeCell(e.action));
      tr.appendChild(makeCell(e.actorId));
      tr.appendChild(makeCell(e.actorRole));
      tr.appendChild(makeCell(String(e.hash || '').slice(0, 16)));
      aBody.appendChild(tr);
    }
  }

  async function refreshAll() {
    try {
      await Promise.all([
        loadOverview(),
        loadRps(),
        loadVerifications(),
        loadQtspsAndQes(),
        loadGovernance(),
        loadVaultAndPortal(),
        loadWebhooksAndAudit(),
      ]);
      setStatus(`Studio synced with role key ${getApiKey()}`);
    } catch (err) {
      setStatus(`Sync error: ${err.message}`);
    }
  }

  // Event bindings
  document.getElementById('refreshAllBtn').addEventListener('click', refreshAll);
  apiKeySelect.addEventListener('change', refreshAll);

  document.getElementById('runRadarBtn').addEventListener('click', async () => {
    try {
      const out = await api('POST', '/api/radar/run', { force: false });
      document.getElementById('radarOutput').textContent = JSON.stringify(out, null, 2);
      setStatus(`Posture radar completed (${out.postureScorePct}%)`);
      await refreshAll();
    } catch (err) {
      document.getElementById('radarOutput').textContent = err.message;
      setStatus(`Radar: ${err.message}`);
    }
  });

  document.getElementById('rpForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const attrs = document.getElementById('rpAttrs').value.split(',').map((s) => s.trim()).filter(Boolean);
      const rp = await api('POST', '/api/rps', {
        name: document.getElementById('rpName').value,
        eudiRpId: document.getElementById('rpEudiId').value,
        lei: document.getElementById('rpLei').value,
        memberState: document.getElementById('rpMs').value,
        sector: document.getElementById('rpSector').value,
        purpose: document.getElementById('rpPurpose').value,
        requestedAttributes: attrs,
        unlinkabilityMode: document.getElementById('rpUnlink').value,
      });
      setStatus(`Registered Relying Party ${rp.eudiRpId}`);
      await refreshAll();
    } catch (err) {
      setStatus(`RP registration error: ${err.message}`);
    }
  });

  document.getElementById('lintForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const attrs = document.getElementById('lintAttrs').value.split(',').map((s) => s.trim()).filter(Boolean);
      const res = await api('POST', '/api/validators/purpose-lint', {
        purpose: document.getElementById('lintPurpose').value,
        requestedAttributes: attrs,
        sector: document.getElementById('lintSector').value,
      });
      document.getElementById('lintOutput').textContent = JSON.stringify(res, null, 2);
    } catch (err) {
      document.getElementById('lintOutput').textContent = err.message;
    }
  });

  document.getElementById('verifyForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const fmt = document.getElementById('verFormat').value;
      const raw = document.getElementById('verPayload').value.trim();
      const body = { rpId: document.getElementById('verRpId').value.trim(), format: fmt };
      if (fmt === 'ISO_18013_5_MDOC') {
        body.mdoc = JSON.parse(raw);
      } else {
        body.compactSdJwt = raw;
      }
      const res = await api('POST', '/api/verifications', body);
      document.getElementById('verifyOutput').textContent = JSON.stringify(res, null, 2);
      setStatus(`Wallet presentation verified: valid=${res.valid}`);
      await refreshAll();
    } catch (err) {
      document.getElementById('verifyOutput').textContent = err.message;
    }
  });

  document.getElementById('qtspForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const qtsp = await api('POST', '/api/qtsps', {
        name: document.getElementById('qtspName').value,
        lei: document.getElementById('qtspLei').value,
        memberState: document.getElementById('qtspMs').value,
        serviceType: document.getElementById('qtspService').value,
      });
      setStatus(`Registered QTSP ${qtsp.name}`);
      await refreshAll();
    } catch (err) {
      setStatus(`QTSP error: ${err.message}`);
    }
  });

  document.getElementById('qesForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const now = Date.now();
      const out = await api('POST', '/api/qes-validations', {
        rpId: document.getElementById('qesRpId').value.trim() || null,
        qtspId: document.getElementById('qesQtspId').value.trim(),
        documentName: document.getElementById('qesDocName').value.trim(),
        documentSha256: document.getElementById('qesSha').value.trim(),
        signatureFormat: document.getElementById('qesFormat').value,
        signatureLevel: document.getElementById('qesLevel').value,
        certValidFrom: new Date(now - 86_400_000 * 90).toISOString(),
        certValidUntil: new Date(now + 86_400_000 * 365).toISOString(),
      });
      setStatus(`QES validation ${out.id}: ${out.etsiStatus}`);
      await refreshAll();
    } catch (err) {
      setStatus(`QES error: ${err.message}`);
    }
  });

  document.getElementById('incidentForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const inc = await api('POST', '/api/incidents', {
        rpId: document.getElementById('incRpId').value.trim() || null,
        memberState: document.getElementById('incMs').value.trim(),
        title: document.getElementById('incTitle').value.trim(),
        severity: document.getElementById('incSeverity').value,
      });
      setStatus(`Logged Art. 19a incident ${inc.id}`);
      await refreshAll();
    } catch (err) {
      setStatus(`Incident error: ${err.message}`);
    }
  });

  document.getElementById('waiverForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const w = await api('POST', '/api/waivers', {
        rpId: document.getElementById('wavRpId').value.trim(),
        waiverType: document.getElementById('wavType').value,
        justification: document.getElementById('wavJust').value.trim(),
      });
      setStatus(`Requested waiver ${w.id}`);
      await refreshAll();
    } catch (err) {
      setStatus(`Waiver error: ${err.message}`);
    }
  });

  document.getElementById('toggleFreezeBtn').addEventListener('click', async () => {
    try {
      const gov = await api('POST', '/api/governance/freeze', {
        freeze: !currentFreezeState,
        reason: 'Supervisory Freeze toggled from Studio',
      });
      setStatus(`Supervisory Freeze: ${gov.supervisoryFreeze ? 'ACTIVE' : 'LIFTED'}`);
      await refreshAll();
    } catch (err) {
      setStatus(`Freeze error: ${err.message}`);
    }
  });

  document.getElementById('vaultForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const doc = await api('POST', '/api/vault', {
        rpId: document.getElementById('vltRpId').value.trim(),
        title: document.getElementById('vltTitle').value.trim(),
        docType: document.getElementById('vltType').value.trim(),
        content: document.getElementById('vltContent').value,
      });
      setStatus(`Stored AES-256-GCM vault doc ${doc.id}`);
      await refreshAll();
    } catch (err) {
      setStatus(`Vault error: ${err.message}`);
    }
  });

  document.getElementById('rotateKekBtn').addEventListener('click', async () => {
    try {
      const out = await api('POST', '/api/vault/rotate-kek', {});
      setStatus(`Rotated Vault KEK to v${out.kekVersion}`);
      await refreshAll();
    } catch (err) {
      setStatus(`KEK rotate error: ${err.message}`);
    }
  });

  document.getElementById('portalInviteForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const inv = await api('POST', '/api/portal/invites', {
        rpId: document.getElementById('piRpId').value.trim(),
        portalRole: document.getElementById('piRole').value,
        recipientName: document.getElementById('piName').value.trim(),
        pin: document.getElementById('piPin').value.trim(),
      });
      setStatus(`Created external portal invite ${inv.id}`);
      await refreshAll();
    } catch (err) {
      setStatus(`Portal invite error: ${err.message}`);
    }
  });

  document.getElementById('webhookForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const wh = await api('POST', '/api/webhooks', {
        name: document.getElementById('whName').value.trim(),
        url: document.getElementById('whUrl').value.trim(),
      });
      setStatus(`Registered webhook ${wh.id}`);
      await refreshAll();
    } catch (err) {
      setStatus(`Webhook error: ${err.message}`);
    }
  });

  document.getElementById('rotateKeysBtn').addEventListener('click', async () => {
    try {
      const out = await api('POST', '/api/keys/rotate', {});
      document.getElementById('exportPreview').textContent = JSON.stringify(out, null, 2);
      setStatus(`Rotated Ed25519 signing key to ${out.activeKid}`);
    } catch (err) {
      setStatus(`Key rotate error: ${err.message}`);
    }
  });

  const exportButtons = [
    ['expRpsCsvBtn', '/api/exports/rps.csv'],
    ['expVerifsCsvBtn', '/api/exports/verifications.csv'],
    ['expQtspsCsvBtn', '/api/exports/qtsps.csv'],
    ['expQesCsvBtn', '/api/exports/qes-validations.csv'],
    ['expAuditCsvBtn', '/api/exports/audit.csv'],
    ['expRegistryJsonBtn', '/api/exports/rp-registry.json'],
    ['expLotlJsonBtn', '/api/exports/lotl-snapshot.json'],
    ['expDossierHtmlBtn', '/api/exports/supervisory-dossier.html'],
    ['expForensicBtn', '/api/exports/forensic-bundle.json'],
  ];
  for (const [btnId, route] of exportButtons) {
    document.getElementById(btnId).addEventListener('click', async () => {
      try {
        const res = await api('GET', route);
        document.getElementById('exportPreview').textContent =
          typeof res === 'string' ? res.slice(0, 4000) : JSON.stringify(res, null, 2);
        setStatus(`Exported ${route}`);
      } catch (err) {
        setStatus(`Export error: ${err.message}`);
      }
    });
  }

  refreshAll();
})();
