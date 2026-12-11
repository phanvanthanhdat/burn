'use strict';

(function () {
  let stateCache = {
    overview: null,
    devices: [],
    selectedDeviceId: null,
    freezeActive: false,
  };

  function el(tag, attrs, text) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (k === 'className') node.className = v;
        else node.setAttribute(k, v);
      }
    }
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function showToast(msg, isError) {
    const banner = document.getElementById('toastBanner');
    banner.textContent = msg;
    banner.className = isError ? 'toast error' : 'toast';
    setTimeout(() => {
      banner.classList.add('hidden');
    }, 4500);
  }

  function getApiKey() {
    return document.getElementById('apiKeySelect').value;
  }

  function getEsigPin() {
    return document.getElementById('esigPinInput').value;
  }

  async function api(method, url, body) {
    const headers = { 'X-API-Key': getApiKey(), Accept: 'application/json' };
    const init = { method, headers };
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(body);
    }
    const res = await fetch(url, init);
    const text = await res.text();
    let data = {};
    try {
      data = JSON.parse(text);
    } catch {
      data = { raw: text };
    }
    if (!res.ok) {
      throw new Error((data && data.message) || `HTTP ${res.status}`);
    }
    return data;
  }

  function populateDeviceSelects(devices) {
    const ids = [
      'controlDeviceSelect',
      'riskDeviceSelect',
      'softwareDeviceSelect',
      'vigilanceDeviceSelect',
      'vaultDeviceSelect',
      'inviteDeviceSelect',
    ];
    for (const selId of ids) {
      const sel = document.getElementById(selId);
      if (!sel) continue;
      const prev = sel.value;
      sel.replaceChildren();
      for (const d of devices) {
        const opt = el('option', { value: d.id }, `${d.name} (${d.classification.euMdrClass})`);
        sel.appendChild(opt);
      }
      if (prev && devices.some((d) => d.id === prev)) sel.value = prev;
    }
    if (!stateCache.selectedDeviceId && devices.length > 0) {
      stateCache.selectedDeviceId = devices[0].id;
    }
  }

  async function loadOverview() {
    const ov = await api('GET', '/api/overview');
    stateCache.overview = ov;
    stateCache.freezeActive = Boolean(ov.inspectionFreeze && ov.inspectionFreeze.active);

    document.getElementById('actorBadge').textContent =
      `${ov.actor.name} · Role: ${ov.actor.role} · Scope: ${ov.actor.regionScope}` +
      (stateCache.freezeActive ? ' · FREEZE ACTIVE' : '');

    const kpiGrid = document.getElementById('kpiGrid');
    kpiGrid.replaceChildren();
    const kpis = [
      ['Registered Devices', ov.metrics.totalDevices],
      ['Release Gate PASS', ov.metrics.certifiedDevices],
      ['Blocked Devices', ov.metrics.blockedDevices],
      ['ISO 14971 Hazards', ov.metrics.totalRisks],
      ['Open Vigilance', ov.metrics.openVigilance],
      ['Vault Evidence', ov.metrics.vaultDocuments],
    ];
    for (const [label, val] of kpis) {
      const card = el('div', { className: 'kpi-card' });
      card.appendChild(el('div', { className: 'kpi-label' }, label));
      card.appendChild(el('div', { className: 'kpi-value' }, val));
      kpiGrid.appendChild(card);
    }

    const wrap = document.getElementById('overviewDeviceTable');
    wrap.replaceChildren();
    for (const g of ov.devices) {
      const row = el('div', { className: 'list-item' });
      const left = el('div');
      left.appendChild(el('strong', null, `${g.deviceName} v${g.version} (${g.deviceId})`));
      left.appendChild(
        el(
          'div',
          { className: 'muted' },
          `EU MDR: ${g.classification.euMdrClass} | FDA: ${g.classification.fdaClass} | IEC 62304: ${g.classification.iec62304Class} | Readiness: ${g.readinessPct}% | Exposure: ${g.exposure.totalExposureUsd}`
        )
      );
      row.appendChild(left);

      const right = el('div', { className: 'btn-row' });
      right.appendChild(
        el('span', { className: `badge ${g.decision === 'PASS' ? 'pass' : 'blocked'}` }, g.decision)
      );
      const certifyBtn = el('button', { className: 'btn small primary', type: 'button' }, 'Certify MDTF1');
      certifyBtn.addEventListener('click', async () => {
        try {
          await api('POST', `/api/devices/${encodeURIComponent(g.deviceId)}/certify`, {
            esigPin: getEsigPin(),
            signatureMeaning: 'TECHNICAL_FILE_RELEASED',
          });
          showToast(`Technical File certified for ${g.deviceName}`);
          await refreshAll();
        } catch (err) {
          showToast(err.message, true);
        }
      });
      right.appendChild(certifyBtn);

      const dossierBtn = el('button', { className: 'btn small', type: 'button' }, 'Dossier HTML');
      dossierBtn.addEventListener('click', async () => {
        try {
          const res = await fetch(`/api/devices/${encodeURIComponent(g.deviceId)}/dossier.html`, {
            headers: { 'X-API-Key': getApiKey() },
          });
          const html = await res.text();
          const blob = new Blob([html], { type: 'text/html' });
          window.open(URL.createObjectURL(blob), '_blank', 'noopener,noreferrer');
        } catch (err) {
          showToast(err.message, true);
        }
      });
      right.appendChild(dossierBtn);

      const eudamedBtn = el('button', { className: 'btn small', type: 'button' }, 'EUDAMED JSON');
      eudamedBtn.addEventListener('click', async () => {
        try {
          const data = await api('GET', `/api/devices/${encodeURIComponent(g.deviceId)}/eudamed`);
          showToast(`Compiled EUDAMED payload for ${data.device.udiDi}`);
        } catch (err) {
          showToast(err.message, true);
        }
      });
      right.appendChild(eudamedBtn);

      row.appendChild(right);
      wrap.appendChild(row);
    }
  }

  async function loadDevicesAndControls() {
    const res = await api('GET', '/api/devices');
    stateCache.devices = res.devices || [];
    populateDeviceSelects(stateCache.devices);

    const sel = document.getElementById('controlDeviceSelect');
    const devId = sel.value || (stateCache.devices[0] && stateCache.devices[0].id);
    if (!devId) return;
    const ctrlRes = await api('GET', `/api/devices/${encodeURIComponent(devId)}/controls`);
    const list = document.getElementById('controlsList');
    list.replaceChildren();
    for (const c of ctrlRes.controls || []) {
      const item = el('div', { className: 'list-item' });
      const left = el('div');
      left.appendChild(el('strong', null, `${c.code} (${c.section})`));
      left.appendChild(el('div', { className: 'muted' }, c.title));
      item.appendChild(left);

      const right = el('div', { className: 'btn-row' });
      right.appendChild(
        el('span', { className: `badge ${c.status === 'IMPLEMENTED' ? 'pass' : 'warn'}` }, c.status)
      );
      if (c.status !== 'IMPLEMENTED') {
        const markBtn = el('button', { className: 'btn small primary', type: 'button' }, 'Mark Implemented');
        markBtn.addEventListener('click', async () => {
          try {
            await api('PATCH', `/api/devices/${encodeURIComponent(devId)}/controls/${encodeURIComponent(c.code)}`, {
              status: 'IMPLEMENTED',
              evidenceRef: `DOC-${c.code}-VERIFIED`,
            });
            showToast(`Updated ${c.code} to IMPLEMENTED`);
            await refreshAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        right.appendChild(markBtn);
      }
      item.appendChild(right);
      list.appendChild(item);
    }
  }

  async function loadRisks() {
    const res = await api('GET', '/api/risks');
    const list = document.getElementById('risksList');
    list.replaceChildren();
    for (const r of res.risks || []) {
      const item = el('div', { className: 'list-item' });
      const left = el('div');
      left.appendChild(el('strong', null, `${r.hazardCode} — ${r.hazardTitle}`));
      left.appendChild(
        el(
          'div',
          { className: 'muted' },
          `Device: ${r.deviceId} | Pre: ${r.assessment.preScore} (${r.assessment.preZone}) -> Post: ${r.assessment.postScore} (${r.assessment.postZone})`
        )
      );
      item.appendChild(left);

      const right = el('div', { className: 'btn-row' });
      right.appendChild(el('span', { className: `badge ${r.status === 'CERTIFIED' ? 'pass' : 'warn'}` }, r.status));
      if (r.status !== 'CERTIFIED') {
        const certBtn = el('button', { className: 'btn small primary', type: 'button' }, 'Certify MDRK1');
        certBtn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/risks/${encodeURIComponent(r.id)}/certify`, {
              esigPin: getEsigPin(),
              signatureMeaning: 'RESIDUAL_RISK_ACCEPTED',
            });
            showToast(`Certified risk ${r.hazardCode}`);
            await refreshAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        right.appendChild(certBtn);
      }
      item.appendChild(right);
      list.appendChild(item);
    }
  }

  async function loadSoftware() {
    const res = await api('GET', '/api/software-releases');
    const list = document.getElementById('softwareList');
    list.replaceChildren();
    for (const s of res.softwareReleases || []) {
      const item = el('div', { className: 'list-item' });
      const left = el('div');
      left.appendChild(el('strong', null, `${s.version} (${s.deviceId} · IEC 62304 ${s.iec62304Class})`));
      left.appendChild(
        el('div', { className: 'muted' }, `Verification: ${s.verificationPassPct}% | SOUP: ${(s.soupComponents || []).length}`)
      );
      item.appendChild(left);

      const right = el('div', { className: 'btn-row' });
      right.appendChild(el('span', { className: `badge ${s.status === 'CERTIFIED' ? 'pass' : 'warn'}` }, s.status));
      if (s.status !== 'CERTIFIED') {
        const certBtn = el('button', { className: 'btn small primary', type: 'button' }, 'Certify MDSP1');
        certBtn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/software-releases/${encodeURIComponent(s.id)}/certify`, {
              esigPin: getEsigPin(),
              signatureMeaning: 'SOFTWARE_RELEASE_APPROVED',
            });
            showToast(`Certified software release ${s.version}`);
            await refreshAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        right.appendChild(certBtn);
      }
      item.appendChild(right);
      list.appendChild(item);
    }
  }

  async function loadVigilanceAndPsur() {
    const [vigRes, psurRes, cerRes] = await Promise.all([
      api('GET', '/api/vigilance'),
      api('GET', '/api/psurs'),
      api('GET', '/api/clinical'),
    ]);

    const summary = document.getElementById('psurCerSummary');
    summary.replaceChildren();
    summary.appendChild(
      el(
        'div',
        { className: 'muted' },
        `PSURs: ${(psurRes.psurs || []).length} | Clinical Evaluations (CER): ${(cerRes.clinicalEvaluations || []).length}`
      )
    );

    const list = document.getElementById('vigilanceList');
    list.replaceChildren();
    for (const v of vigRes.vigilanceReports || []) {
      const item = el('div', { className: 'list-item' });
      const left = el('div');
      left.appendChild(el('strong', null, `${v.id} (${v.category})`));
      left.appendChild(el('div', { className: 'muted' }, `${v.summary} | EU Due: ${v.clock.euDeadlineAt.slice(0, 10)}`));
      item.appendChild(left);

      const right = el('div', { className: 'btn-row' });
      right.appendChild(el('span', { className: `badge ${v.status === 'CLOSED' ? 'pass' : 'blocked'}` }, v.status));
      item.appendChild(right);
      list.appendChild(item);
    }
  }

  async function loadVaultAndPortal() {
    const vaultRes = await api('GET', '/api/vault');
    const vList = document.getElementById('vaultList');
    vList.replaceChildren();
    for (const r of vaultRes.records || []) {
      const item = el('div', { className: 'list-item' });
      const left = el('div');
      left.appendChild(el('strong', null, r.title));
      left.appendChild(
        el('div', { className: 'muted' }, `${r.artifactType} | ${r.retentionYears}yr | KEK: ${r.kekId}${r.shredded ? ' | SHREDDED' : ''}`)
      );
      item.appendChild(left);
      vList.appendChild(item);
    }

    const iList = document.getElementById('invitesList');
    iList.replaceChildren();
    try {
      const invRes = await api('GET', '/api/portal/invites');
      for (const inv of invRes.invites || []) {
        const item = el('div', { className: 'list-item' });
        const left = el('div');
        left.appendChild(el('strong', null, `${inv.organization} (${inv.id})`));
        left.appendChild(el('div', { className: 'muted' }, `${inv.reviewerRole} · Devices: ${inv.deviceIds.join(', ')}`));
        item.appendChild(left);

        const right = el('div', { className: 'btn-row' });
        right.appendChild(el('span', { className: `badge ${inv.status === 'ACTIVE' ? 'pass' : 'blocked'}` }, inv.status));
        if (inv.status === 'ACTIVE') {
          const revBtn = el('button', { className: 'btn small danger', type: 'button' }, 'Revoke');
          revBtn.addEventListener('click', async () => {
            try {
              await api('POST', `/api/portal/invites/${encodeURIComponent(inv.id)}/revoke`);
              showToast(`Revoked invite ${inv.id}`);
              await loadVaultAndPortal();
            } catch (err) {
              showToast(err.message, true);
            }
          });
          right.appendChild(revBtn);
        }
        item.appendChild(right);
        iList.appendChild(item);
      }
    } catch {
      iList.appendChild(el('div', { className: 'muted' }, 'Portal invite administration requires PRRC/QMS/Admin role.'));
    }
  }

  async function loadWebhooksAndAudit() {
    const whList = document.getElementById('webhooksList');
    whList.replaceChildren();
    try {
      const whRes = await api('GET', '/api/webhooks');
      for (const w of whRes.webhooks || []) {
        const item = el('div', { className: 'list-item' });
        const left = el('div');
        left.appendChild(el('strong', null, w.name));
        left.appendChild(el('div', { className: 'muted' }, w.url));
        item.appendChild(left);
        whList.appendChild(item);
      }
    } catch {
      whList.appendChild(el('div', { className: 'muted' }, 'Webhook management requires PRRC/Admin role.'));
    }

    const audRes = await api('GET', '/api/audit');
    const badge = document.getElementById('auditChainStatus');
    badge.textContent = audRes.chain.valid ? `VERIFIED (${audRes.chain.count})` : 'BROKEN';
    badge.className = audRes.chain.valid ? 'badge pass' : 'badge blocked';

    const aList = document.getElementById('auditList');
    aList.replaceChildren();
    for (const e of (audRes.entries || []).slice(0, 20)) {
      const item = el('div', { className: 'list-item' });
      const left = el('div');
      left.appendChild(el('strong', null, `#${e.seq} ${e.action}`));
      left.appendChild(el('div', { className: 'muted' }, `${e.summary} · ${e.actorRole}`));
      item.appendChild(left);
      aList.appendChild(item);
    }
  }

  async function refreshAll() {
    try {
      await loadOverview();
      await loadDevicesAndControls();
      await loadRisks();
      await loadSoftware();
      await loadVigilanceAndPsur();
      await loadVaultAndPortal();
      await loadWebhooksAndAudit();
    } catch (err) {
      showToast(err.message, true);
    }
  }

  function downloadCsv(endpoint, filename) {
    fetch(endpoint, { headers: { 'X-API-Key': getApiKey() } })
      .then((res) => res.blob())
      .then((blob) => {
        const a = document.createElement('a');
        a.href = URL.createObjectURL(blob);
        a.download = filename;
        a.click();
      })
      .catch((err) => showToast(err.message, true));
  }

  // Navigation
  document.querySelectorAll('.nav-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));
      document.querySelectorAll('.view').forEach((v) => v.classList.remove('active'));
      btn.classList.add('active');
      const target = document.getElementById(`view-${btn.dataset.view}`);
      if (target) target.classList.add('active');
      document.getElementById('viewTitle').textContent = btn.textContent;
    });
  });

  document.getElementById('apiKeySelect').addEventListener('change', refreshAll);
  document.getElementById('controlDeviceSelect').addEventListener('change', loadDevicesAndControls);
  document.getElementById('refreshBtn').addEventListener('click', refreshAll);

  document.getElementById('runRadarBtn').addEventListener('click', async () => {
    try {
      const snap = await api('POST', '/api/radar/run');
      showToast(`Posture Radar certified: ${snap.passedDevices}/${snap.totalDevices} PASS`);
      await refreshAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('toggleFreezeBtn').addEventListener('click', async () => {
    try {
      await api('POST', '/api/governance/freeze', {
        active: !stateCache.freezeActive,
        reason: 'Notified Body Unannounced Audit Freeze',
      });
      showToast(!stateCache.freezeActive ? 'Inspection Freeze ENABLED' : 'Inspection Freeze RELEASED');
      await refreshAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('rotateJwksBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/keys/rotate');
      showToast(`Rotated Ed25519 JWKS active kid=${res.activeKid}`);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('rotateKekBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/vault/rotate-kek');
      showToast(`Rotated Vault KEK to ${res.newKekId} (${res.rewrapped} docs re-wrapped)`);
      await loadVaultAndPortal();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('exportDevicesCsvBtn').addEventListener('click', () =>
    downloadCsv('/api/exports/devices.csv', 'mdrforge-devices.csv')
  );
  document.getElementById('exportRisksCsvBtn').addEventListener('click', () =>
    downloadCsv('/api/exports/risks.csv', 'mdrforge-risks.csv')
  );
  document.getElementById('exportVigilanceCsvBtn').addEventListener('click', () =>
    downloadCsv('/api/exports/vigilance.csv', 'mdrforge-vigilance.csv')
  );

  document.getElementById('createDeviceForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await api('POST', '/api/devices', {
        name: fd.get('name'),
        version: fd.get('version'),
        region: fd.get('region'),
        udiDi: fd.get('udiDi'),
        basicUdiDi: fd.get('basicUdiDi'),
        eudamedSrn: fd.get('eudamedSrn'),
        fdaSubmissionId: fd.get('fdaSubmissionId'),
        isSamd: fd.get('isSamd') === 'on',
        isImplantable: fd.get('isImplantable') === 'on',
        seriousDeteriorationRisk: fd.get('seriousDeteriorationRisk') === 'on',
      });
      showToast('Device registered & 24 GSPR/QMSR controls seeded');
      e.target.reset();
      await refreshAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('createRiskForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await api('POST', '/api/risks', {
        deviceId: fd.get('deviceId'),
        hazardCode: fd.get('hazardCode'),
        hazardTitle: fd.get('hazardTitle'),
        preSeverity: Number(fd.get('preSeverity')),
        preProbability: Number(fd.get('preProbability')),
        postSeverity: Number(fd.get('postSeverity')),
        postProbability: Number(fd.get('postProbability')),
        riskControlMeasure: fd.get('riskControlMeasure'),
        mitigationVerified: fd.get('mitigationVerified') === 'on',
      });
      showToast('ISO 14971 hazard logged');
      await refreshAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('createSoftwareForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await api('POST', '/api/software-releases', {
        deviceId: fd.get('deviceId'),
        version: fd.get('version'),
        srsRef: fd.get('srsRef'),
        soupComponents: [
          {
            name: fd.get('soupName'),
            version: fd.get('soupVersion'),
            criticalCveOpen: false,
            mitigated: true,
          },
        ],
      });
      showToast('IEC 62304 software release created');
      await refreshAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('createVigilanceForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await api('POST', '/api/vigilance', {
        deviceId: fd.get('deviceId'),
        category: fd.get('category'),
        summary: fd.get('summary'),
        fscaRequired: fd.get('fscaRequired') === 'on',
      });
      showToast('EU MDR Art. 87 Vigilance report created');
      await refreshAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('storeVaultForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await api('POST', '/api/vault', {
        deviceId: fd.get('deviceId'),
        title: fd.get('title'),
        artifactType: fd.get('artifactType'),
        content: fd.get('content'),
      });
      showToast('Technical documentation encrypted & stored in vault');
      e.target.reset();
      await loadVaultAndPortal();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('createInviteForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      const inv = await api('POST', '/api/portal/invites', {
        deviceIds: [fd.get('deviceId')],
        organization: fd.get('organization'),
        reviewerName: fd.get('reviewerName'),
        reviewerRole: fd.get('reviewerRole'),
        pin: fd.get('pin'),
      });
      showToast(`Issued external portal invite ${inv.id}`);
      await loadVaultAndPortal();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('createWebhookForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await api('POST', '/api/webhooks', {
        name: fd.get('name'),
        url: fd.get('url'),
      });
      showToast('Webhook registered');
      e.target.reset();
      await loadWebhooksAndAudit();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  refreshAll();
})();
