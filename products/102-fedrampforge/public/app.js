'use strict';

(function initFedRampStudio() {
  let apiKey = 'fedramp_adm_demo_001';
  let cachedPackages = [];
  let currentFreezeActive = false;

  const els = {
    roleSelect: document.getElementById('roleSelect'),
    refreshBtn: document.getElementById('refreshBtn'),
    statusBanner: document.getElementById('statusBanner'),
    overviewKpis: document.getElementById('overviewKpis'),
    overviewPackagesBody: document.getElementById('overviewPackagesBody'),
    controlPkgSelect: document.getElementById('controlPkgSelect'),
    controlsTableBody: document.getElementById('controlsTableBody'),
    oscalPreview: document.getElementById('oscalPreview'),
    scanPkgSelect: document.getElementById('scanPkgSelect'),
    poamPkgSelect: document.getElementById('poamPkgSelect'),
    poamsTableBody: document.getElementById('poamsTableBody'),
    deviationsTableBody: document.getElementById('deviationsTableBody'),
    scrPkgSelect: document.getElementById('scrPkgSelect'),
    scrsTableBody: document.getElementById('scrsTableBody'),
    cryptoPkgSelect: document.getElementById('cryptoPkgSelect'),
    cryptoTableBody: document.getElementById('cryptoTableBody'),
    vaultPkgSelect: document.getElementById('vaultPkgSelect'),
    vaultTableBody: document.getElementById('vaultTableBody'),
    invitePkgSelect: document.getElementById('invitePkgSelect'),
    invitesTableBody: document.getElementById('invitesTableBody'),
    freezeStatusText: document.getElementById('freezeStatusText'),
    webhooksTableBody: document.getElementById('webhooksTableBody'),
    auditVerificationText: document.getElementById('auditVerificationText'),
    auditTableBody: document.getElementById('auditTableBody'),
  };

  function showBanner(msg, type) {
    els.statusBanner.textContent = msg;
    els.statusBanner.className = `banner ${type || ''}`;
  }

  function clearEl(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function td(text, cls) {
    const cell = document.createElement('td');
    cell.textContent = text === null || text === undefined ? '' : String(text);
    if (cls) cell.className = cls;
    return cell;
  }

  function pill(text, kind) {
    const span = document.createElement('span');
    span.className = `pill pill-${kind}`;
    span.textContent = text;
    return span;
  }

  async function api(path, options = {}) {
    const res = await fetch(path, {
      ...options,
      headers: {
        'X-API-Key': apiKey,
        'Content-Type': 'application/json',
        ...(options.headers || {}),
      },
    });
    const text = await res.text();
    let data = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch {
      data = { raw: text };
    }
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return data;
  }

  function populatePackageSelects() {
    const selects = [
      els.controlPkgSelect,
      els.scanPkgSelect,
      els.poamPkgSelect,
      els.scrPkgSelect,
      els.cryptoPkgSelect,
      els.vaultPkgSelect,
      els.invitePkgSelect,
    ];
    for (const sel of selects) {
      const prev = sel.value;
      clearEl(sel);
      for (const p of cachedPackages) {
        const opt = document.createElement('option');
        opt.value = p.packageId || p.id;
        opt.textContent = `${p.fedrampId} — ${p.name} (${p.impactLevel})`;
        sel.appendChild(opt);
      }
      if (prev && Array.from(sel.options).some((o) => o.value === prev)) {
        sel.value = prev;
      }
    }
  }

  async function loadOverview() {
    const data = await api('/api/overview');
    cachedPackages = data.packages || [];
    currentFreezeActive = Boolean(data.globalFreeze && data.globalFreeze.active);
    populatePackageSelects();

    clearEl(els.overviewKpis);
    const m = data.metrics || {};
    const kpis = [
      ['CSO Packages', m.totalPackages, `${m.authorizedPackages} Authorized ATO`],
      ['Passing ConMon Gates', m.passingGates, `${m.blockedGates} Blocked`],
      ['Open POA&Ms', m.openPoams, `${m.overduePoams} Overdue SLA`],
      ['Pending SCRs', m.pendingScrs, 'AO Pre-Approval Queue'],
      ['Non-Compliant Crypto', m.nonCompliantCrypto, 'FIPS 140-3 SC-13'],
      ['ConMon Vault Docs', m.vaultDocuments, `${m.auditEvents} Audit Events`],
    ];
    for (const [label, val, sub] of kpis) {
      const card = document.createElement('div');
      card.className = 'card';
      const l = document.createElement('div');
      l.className = 'kpi-label';
      l.textContent = label;
      const v = document.createElement('div');
      v.className = 'kpi-value';
      v.textContent = String(val ?? 0);
      const s = document.createElement('div');
      s.className = 'kpi-sub';
      s.textContent = sub;
      card.append(l, v, s);
      els.overviewKpis.appendChild(card);
    }

    clearEl(els.overviewPackagesBody);
    for (const g of cachedPackages) {
      const tr = document.createElement('tr');
      tr.append(
        td(g.name),
        td(g.fedrampId, 'mono'),
        td(g.impactLevel),
        td(g.agencyCode),
        td(`${g.readinessPct}%`),
        td(`${g.ksiPassPct}%`),
        td(`${g.averageScanCoveragePct}%`),
        td(`${g.openPoamCount} / ${g.overduePoamCount}`)
      );
      const gateCell = document.createElement('td');
      gateCell.appendChild(pill(g.decision, g.decision === 'PASS' ? 'pass' : 'fail'));
      tr.appendChild(gateCell);
      els.overviewPackagesBody.appendChild(tr);
    }

    els.freezeStatusText.textContent = currentFreezeActive
      ? `ACTIVE FREEZE: ${data.globalFreeze.reason}`
      : 'No active FedRAMP PMO / Agency AO audit freeze.';
  }

  async function loadControls() {
    const pkgId = els.controlPkgSelect.value;
    if (!pkgId) return;
    const data = await api(`/api/packages/${encodeURIComponent(pkgId)}/controls`);
    clearEl(els.controlsTableBody);
    for (const c of (data.controls || []).slice(0, 25)) {
      const tr = document.createElement('tr');
      tr.append(
        td(c.id, 'mono'),
        td(c.family),
        td(c.title),
        td(c.ksi || '-', 'mono'),
        td(c.coreAnnual ? 'CORE' : '3-YR'),
        td(c.status)
      );
      const actCell = document.createElement('td');
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'secondary';
      btn.textContent = c.status === 'IMPLEMENTED' ? 'Mark Partial' : 'Mark Implemented';
      btn.addEventListener('click', async () => {
        try {
          const next = c.status === 'IMPLEMENTED' ? 'PARTIALLY_IMPLEMENTED' : 'IMPLEMENTED';
          await api(`/api/packages/${encodeURIComponent(pkgId)}/controls/${encodeURIComponent(c.id)}`, {
            method: 'PUT',
            body: JSON.stringify({ status: next }),
          });
          showBanner(`Updated ${c.id} -> ${next}`, 'ok');
          await refreshAll();
        } catch (err) {
          showBanner(err.message, 'error');
        }
      });
      actCell.appendChild(btn);
      tr.appendChild(actCell);
      els.controlsTableBody.appendChild(tr);
    }
  }

  async function loadPoamsAndDeviations() {
    const [poamRes, devRes] = await Promise.all([api('/api/poams'), api('/api/deviations')]);
    clearEl(els.poamsTableBody);
    for (const p of poamRes.poams || []) {
      const tr = document.createElement('tr');
      tr.append(
        td(p.id, 'mono'),
        td(p.controlId, 'mono'),
        td(p.title),
        td(`${p.severity}${p.isCisaKev ? ' (KEV 14d)' : ` (${p.slaDays}d)`}`),
        td(String(p.statutoryDueDate || '').slice(0, 10)),
        td(p.status)
      );
      const act = document.createElement('td');
      if (p.status !== 'CLOSED') {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'secondary';
        btn.textContent = 'Close w/ Rescan';
        btn.addEventListener('click', async () => {
          try {
            await api(`/api/poams/${encodeURIComponent(p.id)}/close`, {
              method: 'POST',
              body: JSON.stringify({ rescanEvidenceHash: 'rescan_sha256_verified_clean_20261207' }),
            });
            showBanner(`Closed POA&M ${p.id}`, 'ok');
            await refreshAll();
          } catch (err) {
            showBanner(err.message, 'error');
          }
        });
        act.appendChild(btn);
      }
      tr.appendChild(act);
      els.poamsTableBody.appendChild(tr);
    }

    clearEl(els.deviationsTableBody);
    for (const d of devRes.deviations || []) {
      const tr = document.createElement('tr');
      tr.append(td(d.id, 'mono'), td(d.poamId, 'mono'), td(d.requestType), td(d.compensatingControls), td(d.status));
      const act = document.createElement('td');
      if (d.status !== 'APPROVED') {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.textContent = 'Approve DR';
        btn.addEventListener('click', async () => {
          try {
            await api(`/api/deviations/${encodeURIComponent(d.id)}/approve`, { method: 'POST', body: '{}' });
            showBanner(`Approved Deviation ${d.id}`, 'ok');
            await refreshAll();
          } catch (err) {
            showBanner(err.message, 'error');
          }
        });
        act.appendChild(btn);
      }
      tr.appendChild(act);
      els.deviationsTableBody.appendChild(tr);
    }
  }

  async function loadScrs() {
    const res = await api('/api/scrs');
    clearEl(els.scrsTableBody);
    for (const s of res.scrs || []) {
      const tr = document.createElement('tr');
      tr.append(
        td(s.id, 'mono'),
        td(s.packageId, 'mono'),
        td(s.title),
        td(s.changeType),
        td(`${s.siaRiskScore}/100 (${s.riskTier})`),
        td(s.status)
      );
      const act = document.createElement('td');
      if (s.requiresAoPreApproval && s.status !== 'APPROVED') {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.textContent = 'Approve SCR';
        btn.addEventListener('click', async () => {
          try {
            await api(`/api/scrs/${encodeURIComponent(s.id)}/approve`, {
              method: 'POST',
              body: JSON.stringify({ threePaoSiaRef: s.threePaoSiaRef || 'SIA-3PAO-VERIFIED-2026' }),
            });
            showBanner(`Approved SCR ${s.id}`, 'ok');
            await refreshAll();
          } catch (err) {
            showBanner(err.message, 'error');
          }
        });
        act.appendChild(btn);
      }
      tr.appendChild(act);
      els.scrsTableBody.appendChild(tr);
    }
  }

  async function loadCrypto() {
    const res = await api('/api/crypto');
    clearEl(els.cryptoTableBody);
    for (const c of res.modules || []) {
      const tr = document.createElement('tr');
      tr.append(
        td(c.moduleName),
        td(c.cmvpNumber, 'mono'),
        td(`${c.standard} L${c.securityLevel}`),
        td(c.fipsModeEnforced ? 'ENFORCED' : 'OFF'),
        td(c.compliant ? 'YES' : 'NO'),
        td(c.status)
      );
      const act = document.createElement('td');
      if (c.compliant && c.status !== 'ATTESTED') {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.textContent = 'Attest FRCR1';
        btn.addEventListener('click', async () => {
          try {
            await api(`/api/crypto/${encodeURIComponent(c.id)}/attest`, { method: 'POST', body: '{}' });
            showBanner(`Attested FIPS module ${c.cmvpNumber}`, 'ok');
            await refreshAll();
          } catch (err) {
            showBanner(err.message, 'error');
          }
        });
        act.appendChild(btn);
      }
      tr.appendChild(act);
      els.cryptoTableBody.appendChild(tr);
    }
  }

  async function loadVaultAndPortal() {
    const vaultRes = await api('/api/vault');
    clearEl(els.vaultTableBody);
    for (const d of vaultRes.documents || []) {
      const tr = document.createElement('tr');
      tr.append(
        td(d.id, 'mono'),
        td(d.title),
        td(d.sensitivityMarking),
        td(`v${d.kekVersionAtWrite}`),
        td(d.legalHold ? 'HOLD' : 'NO'),
        td(d.status)
      );
      els.vaultTableBody.appendChild(tr);
    }

    clearEl(els.invitesTableBody);
    try {
      const invRes = await api('/api/portal/invites');
      for (const inv of invRes.invites || []) {
        const tr = document.createElement('tr');
        tr.append(td(inv.id, 'mono'), td(inv.packageId, 'mono'), td(inv.portalRole), td(inv.recipientOrg), td(inv.status));
        const act = document.createElement('td');
        if (inv.status === 'ACTIVE') {
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.className = 'danger';
          btn.textContent = 'Revoke';
          btn.addEventListener('click', async () => {
            try {
              await api(`/api/portal/invites/${encodeURIComponent(inv.id)}/revoke`, { method: 'POST', body: '{}' });
              showBanner(`Revoked invite ${inv.id}`, 'ok');
              await refreshAll();
            } catch (err) {
              showBanner(err.message, 'error');
            }
          });
          act.appendChild(btn);
        }
        tr.appendChild(act);
        els.invitesTableBody.appendChild(tr);
      }
    } catch {
      // Role without portal:admin permission
    }
  }

  async function loadGovernance() {
    clearEl(els.webhooksTableBody);
    try {
      const whRes = await api('/api/webhooks');
      for (const w of whRes.webhooks || []) {
        const tr = document.createElement('tr');
        tr.append(td(w.id, 'mono'), td(w.name), td(w.url, 'mono'), td(w.active ? 'ACTIVE' : 'PAUSED'));
        els.webhooksTableBody.appendChild(tr);
      }
    } catch {
      // Role without webhooks:read
    }

    const auditRes = await api('/api/audit');
    const v = auditRes.verification || {};
    els.auditVerificationText.textContent = `Chain Status: ${v.valid ? 'VERIFIED' : 'BROKEN'} (${v.count || 0} immutable SHA-256 records)`;
    clearEl(els.auditTableBody);
    for (const e of (auditRes.entries || []).slice(-25).reverse()) {
      const tr = document.createElement('tr');
      tr.append(
        td(e.seq),
        td(String(e.timestamp || '').slice(0, 19)),
        td(e.action, 'mono'),
        td(`${e.actorId} (${e.actorRole})`),
        td(String(e.hash || '').slice(0, 16) + '...', 'mono')
      );
      els.auditTableBody.appendChild(tr);
    }
  }

  async function refreshAll() {
    try {
      await loadOverview();
      await Promise.all([
        loadControls(),
        loadPoamsAndDeviations(),
        loadScrs(),
        loadCrypto(),
        loadVaultAndPortal(),
        loadGovernance(),
      ]);
    } catch (err) {
      showBanner(err.message, 'error');
    }
  }

  // Navigation tabs
  document.querySelectorAll('.nav-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));
      document.querySelectorAll('.view-panel').forEach((p) => p.classList.remove('active'));
      btn.classList.add('active');
      const target = document.getElementById(btn.getAttribute('data-view'));
      if (target) target.classList.add('active');
    });
  });

  els.roleSelect.addEventListener('change', () => {
    apiKey = els.roleSelect.value;
    showBanner(`Switched RBAC session to ${els.roleSelect.options[els.roleSelect.selectedIndex].text}`, 'ok');
    refreshAll();
  });

  els.refreshBtn.addEventListener('click', refreshAll);
  els.controlPkgSelect.addEventListener('change', loadControls);

  document.getElementById('runRadarBtn').addEventListener('click', async () => {
    try {
      const res = await api('/api/radar/run', { method: 'POST', body: '{}' });
      showBanner(`Posture Radar executed: ${res.passing}/${res.totalPackages} packages PASS`, 'ok');
      await refreshAll();
    } catch (err) {
      showBanner(err.message, 'error');
    }
  });

  document.getElementById('exportHtmlBtn').addEventListener('click', () => {
    window.open(`/api/exports/conmon-pack.html?apiKey=${encodeURIComponent(apiKey)}`, '_blank');
  });

  document.getElementById('exportPoamsCsvBtn').addEventListener('click', () => {
    window.open(`/api/exports/poams.csv?apiKey=${encodeURIComponent(apiKey)}`, '_blank');
  });

  document.getElementById('loadOscalBtn').addEventListener('click', async () => {
    try {
      const pkgId = els.controlPkgSelect.value;
      const oscal = await api(`/api/packages/${encodeURIComponent(pkgId)}/oscal-conmon`);
      els.oscalPreview.textContent = JSON.stringify(oscal, null, 2).slice(0, 4000);
      els.oscalPreview.classList.remove('hidden');
    } catch (err) {
      showBanner(err.message, 'error');
    }
  });

  document.getElementById('registerPackageForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await api('/api/packages', {
        method: 'POST',
        body: JSON.stringify({
          fedrampId: document.getElementById('pkgFedrampId').value,
          name: document.getElementById('pkgName').value,
          csoOrgName: document.getElementById('pkgCsoOrg').value,
          agencyCode: document.getElementById('pkgAgency').value,
          impactLevel: document.getElementById('pkgImpact').value,
          regions: document.getElementById('pkgRegions').value.split(',').map((s) => s.trim()).filter(Boolean),
          usPersonOnly: true,
          threePaoOrgName: document.getElementById('pkg3paoOrg').value,
          threePaoAccreditation: document.getElementById('pkg3paoCert').value,
          fedramp20xEnabled: true,
        }),
      });
      showBanner('FedRAMP CSO package registered', 'ok');
      await refreshAll();
    } catch (err) {
      showBanner(err.message, 'error');
    }
  });

  document.getElementById('recordScanForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await api('/api/scans', {
        method: 'POST',
        body: JSON.stringify({
          packageId: els.scanPkgSelect.value,
          scanType: document.getElementById('scanType').value,
          scannerTool: document.getElementById('scanTool').value,
          assetsScanned: Number(document.getElementById('scanAssetsScanned').value),
          totalAssets: Number(document.getElementById('scanTotalAssets').value),
        }),
      });
      showBanner('Monthly ConMon scan recorded', 'ok');
      await refreshAll();
    } catch (err) {
      showBanner(err.message, 'error');
    }
  });

  document.getElementById('createPoamForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await api('/api/poams', {
        method: 'POST',
        body: JSON.stringify({
          packageId: els.poamPkgSelect.value,
          controlId: document.getElementById('poamControlId').value,
          cveId: document.getElementById('poamCveId').value || null,
          title: document.getElementById('poamTitle').value,
          severity: document.getElementById('poamSeverity').value,
          isCisaKev: document.getElementById('poamKev').value === 'true',
          remediationBudgetCents: document.getElementById('poamBudget').value,
        }),
      });
      showBanner('POA&M item created within statutory FedRAMP SLA', 'ok');
      await refreshAll();
    } catch (err) {
      showBanner(err.message, 'error');
    }
  });

  document.getElementById('createScrForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await api('/api/scrs', {
        method: 'POST',
        body: JSON.stringify({
          packageId: els.scrPkgSelect.value,
          title: document.getElementById('scrTitle').value,
          changeType: document.getElementById('scrType').value,
          threePaoSiaRef: document.getElementById('scrSiaRef').value || null,
          description: document.getElementById('scrDesc').value,
        }),
      });
      showBanner('Significant Change Request submitted', 'ok');
      await refreshAll();
    } catch (err) {
      showBanner(err.message, 'error');
    }
  });

  document.getElementById('createCryptoForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await api('/api/crypto', {
        method: 'POST',
        body: JSON.stringify({
          packageId: els.cryptoPkgSelect.value,
          moduleName: document.getElementById('cryptoName').value,
          cmvpNumber: document.getElementById('cryptoCmvp').value,
          standard: document.getElementById('cryptoStandard').value,
          securityLevel: Number(document.getElementById('cryptoLevel').value),
          fipsModeEnforced: true,
          algorithms: document.getElementById('cryptoAlgs').value.split(',').map((s) => s.trim()).filter(Boolean),
        }),
      });
      showBanner('Cryptographic module registered', 'ok');
      await refreshAll();
    } catch (err) {
      showBanner(err.message, 'error');
    }
  });

  document.getElementById('storeVaultForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await api('/api/vault', {
        method: 'POST',
        body: JSON.stringify({
          packageId: els.vaultPkgSelect.value,
          title: document.getElementById('vaultTitle').value,
          docType: document.getElementById('vaultDocType').value,
          content: document.getElementById('vaultContent').value,
        }),
      });
      showBanner('Encrypted artifact stored in 7-year AES-256-GCM vault', 'ok');
      await refreshAll();
    } catch (err) {
      showBanner(err.message, 'error');
    }
  });

  document.getElementById('rotateKekBtn').addEventListener('click', async () => {
    try {
      const r = await api('/api/vault/rotate-kek', { method: 'POST', body: '{}' });
      showBanner(`Vault KEK rotated to v${r.kekVersion} (${r.rewrappedDeks} DEKs re-wrapped)`, 'ok');
      await refreshAll();
    } catch (err) {
      showBanner(err.message, 'error');
    }
  });

  document.getElementById('createInviteForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const inv = await api('/api/portal/invites', {
        method: 'POST',
        body: JSON.stringify({
          packageId: els.invitePkgSelect.value,
          portalRole: document.getElementById('inviteRole').value,
          recipientOrg: document.getElementById('inviteOrg').value,
          pin: document.getElementById('invitePin').value,
        }),
      });
      showBanner(`Created external portal invite ${inv.id}`, 'ok');
      await refreshAll();
    } catch (err) {
      showBanner(err.message, 'error');
    }
  });

  document.getElementById('freezeBtn').addEventListener('click', async () => {
    try {
      await api('/api/governance/freeze', {
        method: 'POST',
        body: JSON.stringify({ active: !currentFreezeActive, reason: 'FedRAMP PMO Assessment Hold' }),
      });
      showBanner(currentFreezeActive ? 'Cleared PMO Freeze' : 'Enabled Global PMO Freeze', 'ok');
      await refreshAll();
    } catch (err) {
      showBanner(err.message, 'error');
    }
  });

  document.getElementById('rotateJwksBtn').addEventListener('click', async () => {
    try {
      const r = await api('/api/keys/rotate', { method: 'POST', body: '{}' });
      showBanner(`Rotated Ed25519 signing key -> ${r.activeKid}`, 'ok');
      await refreshAll();
    } catch (err) {
      showBanner(err.message, 'error');
    }
  });

  document.getElementById('createWebhookForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await api('/api/webhooks', {
        method: 'POST',
        body: JSON.stringify({
          name: document.getElementById('whName').value,
          url: document.getElementById('whUrl').value,
        }),
      });
      showBanner('Webhook registered', 'ok');
      await refreshAll();
    } catch (err) {
      showBanner(err.message, 'error');
    }
  });

  refreshAll();
})();
