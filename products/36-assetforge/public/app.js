'use strict';

(function () {
  const DEFAULT_DEMO_KEY = 'af_adm_demo_00000000000000000000000000000001';
  let apiKey = window.localStorage.getItem('assetforge_api_key') || DEFAULT_DEMO_KEY;
  let cachedAssets = [];
  let cachedEmployees = [];

  const $ = (id) => document.getElementById(id);

  function esc(val) {
    return String(val ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function fmtUsd(cents) {
    return `$${((Number(cents) || 0) / 100).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
  }

  function showToast(msg, isError = false) {
    const el = $('toastBanner');
    el.textContent = msg;
    el.classList.remove('hidden', 'error');
    if (isError) el.classList.add('error');
    window.clearTimeout(showToast._timer);
    showToast._timer = window.setTimeout(() => el.classList.add('hidden'), 5000);
  }

  async function apiFetch(url, options = {}) {
    const res = await fetch(url, {
      ...options,
      headers: {
        'Content-Type': 'application/json',
        'X-API-Key': apiKey,
        ...(options.headers || {})
      }
    });
    const text = await res.text();
    let data = null;
    try {
      data = JSON.parse(text);
    } catch {
      data = text;
    }
    if (!res.ok) {
      throw new Error((data && data.error) || `HTTP ${res.status}`);
    }
    return data;
  }

  function pillClass(status) {
    if (['COMPLIANT', 'ASSIGNED', 'WIPED_READY', 'CLOSED_VERIFIED', 'EXEMPT', 'DELIVERED'].includes(status)) return 'pill pill-ok';
    if (['WARNING', 'PENDING_HANDOVER', 'IN_TRANSIT', 'RETURNED_AWAITING_WIPE', 'RETURNED_PENDING_WIPE', 'MEDIUM'].includes(status)) return 'pill pill-warn';
    if (['NON_COMPLIANT', 'LOST_STOLEN', 'CRITICAL', 'HIGH', 'RETURN_REQUESTED', 'FAILED'].includes(status)) return 'pill pill-bad';
    return 'pill';
  }

  function switchView(viewName) {
    document.querySelectorAll('.nav-btn').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.view === viewName);
    });
    document.querySelectorAll('.view').forEach((sec) => {
      sec.classList.toggle('active', sec.id === `view-${viewName}`);
    });
    const titles = {
      overview: 'Command Overview',
      assets: 'Hardware Asset Inventory',
      compliance: 'MDM & Encryption Compliance',
      offboarding: 'Employee Offboarding Return Custody',
      wipe: 'NIST SP 800-88 Wipe & Ed25519 Certificates',
      vault: 'AES-256-GCM Encrypted Evidence Vault',
      governance: 'SOC2 Audit Trail & Integrations'
    };
    $('pageTitle').textContent = titles[viewName] || 'AssetForge';
  }

  async function refreshAll() {
    try {
      const [dash, assetsRes, empsRes, offRes, certsRes, vaultRes, hooksRes, auditRes] = await Promise.all([
        apiFetch('/api/dashboard'),
        apiFetch('/api/assets'),
        apiFetch('/api/employees'),
        apiFetch('/api/offboarding'),
        apiFetch('/api/certificates'),
        apiFetch('/api/vault'),
        apiFetch('/api/webhooks'),
        apiFetch('/api/audit?limit=40')
      ]);

      cachedAssets = assetsRes.assets || [];
      cachedEmployees = empsRes.employees || [];

      $('workspaceSubtitle').textContent = `${dash.workspace.name} — ${dash.workspace.soc2Framework}`;
      $('roleBadge').textContent = `Connected as: ${dash.role}`;
      renderOverview(dash);
      renderAssets();
      renderCompliance();
      renderOffboarding(offRes.offboardingCases || []);
      renderCerts(certsRes.certificates || []);
      renderVault(vaultRes);
      renderGovernance(hooksRes.webhooks || [], auditRes.auditLog || []);
      populateSelects();
    } catch (err) {
      showToast(`Load failed: ${err.message}`, true);
    }
  }

  function renderOverview(dash) {
    const s = dash.summary;
    const kpis = [
      { label: 'Endpoint Compliance', val: `${s.complianceRatePct}%`, sub: `${s.compliantEndpoints + s.exemptEndpoints}/${s.activeEndpoints} active endpoints` },
      { label: 'Disk Encryption', val: `${s.encryptionCoveragePct}%`, sub: `MDM: ${s.mdmCoveragePct}% | EDR: ${s.edrCoveragePct}%` },
      { label: 'Fleet Book Value', val: fmtUsd(s.totalBookValueCents), sub: `Purchase: ${fmtUsd(s.totalPurchaseCents)}` },
      { label: 'Offboarding At-Risk', val: fmtUsd(s.offboardingAtRiskCents), sub: `${s.openOffboardingCases} open (${s.overdueOffboardingCases} overdue)` },
      { label: 'Pending NIST Wipe', val: String(s.pendingWipeCount), sub: `Pending handover: ${s.pendingHandoverCount}` },
      { label: 'Signed Certs', val: String(s.certificatesIssued), sub: `Vault items: ${s.vaultItemsCount}` }
    ];
    $('overviewKpis').innerHTML = kpis.map((k) => `
      <div class="kpi-card">
        <div class="kpi-label">${esc(k.label)}</div>
        <div class="kpi-value">${esc(k.val)}</div>
        <div class="kpi-sub">${esc(k.sub)}</div>
      </div>
    `).join('');

    $('violationCountPill').textContent = `${s.activeViolations.length} violations`;
    $('auditChainPill').textContent = dash.auditChain.valid
      ? `SHA-256 Chain OK (${dash.auditChain.checked})`
      : 'AUDIT TAMPERED';
    $('auditChainPill').className = dash.auditChain.valid ? 'pill pill-ok' : 'pill pill-bad';

    $('overviewViolationsBody').innerHTML = s.activeViolations.length === 0
      ? '<tr><td colspan="4" class="muted">Zero active compliance violations.</td></tr>'
      : s.activeViolations.map((v) => `
        <tr>
          <td class="mono">${esc(v.assetTag)}</td>
          <td>${esc(v.assignedToName || 'Unassigned')}</td>
          <td>${esc(v.code)}<div class="muted small">${esc(v.detail)}</div></td>
          <td><span class="${pillClass(v.severity)}">${esc(v.severity)}</span></td>
        </tr>
      `).join('');

    const deptEntries = Object.entries(s.byDepartment || {});
    $('overviewDeptBody').innerHTML = deptEntries.map(([dept, info]) => `
      <tr>
        <td>${esc(dept)}</td>
        <td>${esc(info.assets)}</td>
        <td>${esc(info.compliant)}/${esc(info.activeEndpoints)}</td>
        <td>${esc(fmtUsd(info.bookValueCents))}</td>
      </tr>
    `).join('');
  }

  function renderAssets() {
    const q = ($('assetSearchInput').value || '').trim().toLowerCase();
    const st = $('assetStatusFilter').value || '';
    const filtered = cachedAssets.filter((a) => {
      if (st && a.status !== st) return false;
      if (q && !`${a.assetTag} ${a.serialNumber} ${a.manufacturer} ${a.model} ${a.assignedToName || ''}`.toLowerCase().includes(q)) return false;
      return true;
    });

    $('assetsTableBody').innerHTML = filtered.map((a) => `
      <tr>
        <td><div class="mono">${esc(a.assetTag)}</div><div class="muted small mono">${esc(a.serialNumber)}</div></td>
        <td>${esc(a.manufacturer)} ${esc(a.model)}<div class="muted small">${esc(a.category)}</div></td>
        <td><span class="${pillClass(a.status)}">${esc(a.status)}</span></td>
        <td>${esc(a.assignedToName || 'IT Stockroom')}<div class="muted small">${esc(a.assignedToEmail || a.location)}</div></td>
        <td>${esc(fmtUsd(a.depreciation.bookValueCents))}<div class="muted small">-${esc(a.depreciation.depreciationPct)}% dep</div></td>
        <td><span class="${pillClass(a.compliance.status)}">${esc(a.compliance.status)}</span></td>
        <td>
          <button class="btn btn-secondary btn-sm" data-action="custody" data-id="${esc(a.id)}" type="button">Custody</button>
          <button class="btn btn-danger btn-sm" data-action="lost" data-id="${esc(a.id)}" type="button">Lost</button>
        </td>
      </tr>
    `).join('');
  }

  function renderCompliance() {
    const endpoints = cachedAssets.filter((a) => a.endpointPosture);
    $('complianceTableBody').innerHTML = endpoints.map((a) => {
      const ep = a.endpointPosture;
      return `
        <tr>
          <td class="mono">${esc(a.assetTag)}<div class="muted small">${esc(a.model)}</div></td>
          <td>${esc(a.assignedToName || 'Stockroom')}</td>
          <td><span class="${ep.diskEncrypted ? 'pill pill-ok' : 'pill pill-bad'}">${ep.diskEncrypted ? esc(ep.encryptionTool || 'YES') : 'NO'}</span></td>
          <td><span class="${ep.mdmEnrolled ? 'pill pill-ok' : 'pill pill-bad'}">${ep.mdmEnrolled ? esc(ep.mdmProvider || 'YES') : 'NO'}</span></td>
          <td><span class="${ep.edrActive ? 'pill pill-ok' : 'pill pill-bad'}">${ep.edrActive ? 'ACTIVE' : 'OFF'}</span></td>
          <td>${ep.osUpToDate ? 'Patched' : 'Outdated'} / ${esc(ep.screenLockMaxSeconds)}s</td>
          <td>${esc(a.compliance.score)}</td>
          <td><span class="${pillClass(a.compliance.status)}">${esc(a.compliance.status)}</span></td>
        </tr>
      `;
    }).join('');
  }

  function renderOffboarding(cases) {
    $('offboardingTableBody').innerHTML = cases.length === 0
      ? '<tr><td colspan="5" class="muted">No offboarding cases yet.</td></tr>'
      : cases.map((c) => {
        const itemsHtml = (c.items || []).map((i) => `
          <div class="small" style="margin-bottom:6px">
            <span class="mono">${esc(i.assetTag)}</span> (${esc(i.model)}) —
            <span class="${pillClass(i.returnStatus)}">${esc(i.returnStatus)}</span>
            ${i.trackingNumber ? `<span class="muted mono"> [${esc(i.carrier)} ${esc(i.trackingNumber)}]</span>` : ''}
            ${i.returnStatus === 'RETURN_REQUESTED' || i.returnStatus === 'IN_TRANSIT'
              ? `<button class="btn btn-secondary btn-sm" data-action="receive-return" data-case-id="${esc(c.id)}" data-asset-id="${esc(i.assetId)}" type="button">Receive at IT Bench</button>`
              : ''}
          </div>
        `).join('');
        return `
          <tr>
            <td><strong>${esc(c.employeeName)}</strong><div class="muted small">${esc(c.employeeEmail)}</div></td>
            <td class="mono small">${esc((c.returnDueAt || '').slice(0, 10))}</td>
            <td><span class="${pillClass(c.status)}">${esc(c.status)}</span></td>
            <td>${esc(fmtUsd(c.atRiskBookValueCents))}</td>
            <td>${itemsHtml || '<span class="muted">No assets</span>'}</td>
          </tr>
        `;
      }).join('');
  }

  function renderCerts(certs) {
    $('certsTableBody').innerHTML = certs.map((c) => `
      <tr>
        <td><span class="pill">${esc(c.typ)}</span></td>
        <td class="mono">${esc(c.assetTag || 'FLEET')}</td>
        <td>${esc(c.summary)}</td>
        <td class="mono small">${esc(c.fingerprint)}</td>
        <td class="small">${esc((c.issuedAt || '').slice(0, 10))}</td>
        <td>
          <button class="btn btn-secondary btn-sm" data-action="verify-cert" data-cert="${esc(c.certificate)}" type="button">Verify</button>
          <button class="btn btn-secondary btn-sm" data-action="open-cert-html" data-id="${esc(c.id)}" type="button">A4 HTML</button>
        </td>
      </tr>
    `).join('');
  }

  function renderVault(vaultRes) {
    $('activeVaultKidPill').textContent = `Active KEK: ${vaultRes.activeVaultKid}`;
    const items = vaultRes.vaultItems || [];
    $('vaultTableBody').innerHTML = items.map((v) => `
      <tr>
        <td class="mono">${esc(v.assetTag)}</td>
        <td><span class="pill">${esc(v.kind)}</span></td>
        <td>${esc(v.title)}</td>
        <td class="mono small">${esc(v.kid)}</td>
        <td class="mono small">${esc(String(v.sha256 || '').slice(0, 16))}</td>
        <td><button class="btn btn-secondary btn-sm" data-action="decrypt-vault" data-id="${esc(v.id)}" type="button">Decrypt</button></td>
      </tr>
    `).join('');
  }

  function renderGovernance(hooks, auditLog) {
    $('webhooksTableBody').innerHTML = hooks.length === 0
      ? '<tr><td colspan="3" class="muted">No webhooks configured.</td></tr>'
      : hooks.map((w) => `
        <tr>
          <td class="mono small">${esc(w.url)}</td>
          <td><span class="${pillClass(w.lastStatus || 'ACTIVE')}">${esc(w.lastStatus || 'READY')}</span></td>
          <td><button class="btn btn-secondary btn-sm" data-action="test-webhook" data-id="${esc(w.id)}" type="button">Ping</button></td>
        </tr>
      `).join('');

    $('auditTableBody').innerHTML = auditLog.map((e) => `
      <tr>
        <td class="mono">#${esc(e.seq)}</td>
        <td class="small">${esc((e.ts || '').replace('T', ' ').slice(0, 19))}</td>
        <td class="mono">${esc(e.action)}</td>
        <td class="small">${esc(e.actor)}</td>
        <td class="mono small">${esc(e.targetType)}:${esc(e.targetId)}</td>
        <td class="mono small">${esc(String(e.hash || '').slice(0, 16))}</td>
      </tr>
    `).join('');
  }

  function populateSelects() {
    const stockOpts = cachedAssets
      .filter((a) => ['IN_STOCK', 'WIPED_READY'].includes(a.status))
      .map((a) => `<option value="${esc(a.id)}">${esc(a.assetTag)} — ${esc(a.manufacturer)} ${esc(a.model)} (${esc(a.status)})</option>`)
      .join('');
    $('assignAssetSelect').innerHTML = stockOpts || '<option value="">No available stock assets</option>';

    const empOpts = cachedEmployees
      .map((e) => `<option value="${esc(e.id)}">${esc(e.name)} (${esc(e.email)} — ${esc(e.status)})</option>`)
      .join('');
    $('assignEmployeeSelect').innerHTML = empOpts;
    $('offboardEmployeeSelect').innerHTML = empOpts;
    $('portalEmployeeSelect').innerHTML = empOpts;

    const epOpts = cachedAssets
      .filter((a) => a.endpointPosture)
      .map((a) => `<option value="${esc(a.id)}">${esc(a.assetTag)} — ${esc(a.model)} (${esc(a.assignedToName || 'Stock')})</option>`)
      .join('');
    $('postureAssetSelect').innerHTML = epOpts;

    const wipeOpts = cachedAssets
      .filter((a) => ['RETURNED_PENDING_WIPE', 'IN_STOCK', 'MAINTENANCE', 'LOST_STOLEN'].includes(a.status))
      .map((a) => `<option value="${esc(a.id)}">${esc(a.assetTag)} — ${esc(a.model)} (${esc(a.status)})</option>`)
      .join('');
    $('wipeAssetSelect').innerHTML = wipeOpts || '<option value="">No wipe-eligible assets</option>';

    const allAssetOpts = '<option value="">Workspace-level Evidence</option>' + cachedAssets
      .map((a) => `<option value="${esc(a.id)}">${esc(a.assetTag)} — ${esc(a.model)}</option>`)
      .join('');
    $('vaultAssetSelect').innerHTML = allAssetOpts;
  }

  async function downloadAuthenticated(url) {
    try {
      const res = await fetch(url, { headers: { 'X-API-Key': apiKey } });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const blob = await res.blob();
      const objUrl = URL.createObjectURL(blob);
      window.open(objUrl, '_blank', 'noopener');
    } catch (err) {
      showToast(`Export failed: ${err.message}`, true);
    }
  }

  function bindEvents() {
    $('apiKeyInput').value = apiKey;

    $('mainNav').addEventListener('click', (e) => {
      const btn = e.target.closest('.nav-btn');
      if (btn && btn.dataset.view) switchView(btn.dataset.view);
    });

    $('applyKeyBtn').addEventListener('click', () => {
      apiKey = $('apiKeyInput').value.trim();
      window.localStorage.setItem('assetforge_api_key', apiKey);
      refreshAll();
    });

    $('assetSearchInput').addEventListener('input', renderAssets);
    $('assetStatusFilter').addEventListener('change', renderAssets);

    $('runSweepBtn').addEventListener('click', async () => {
      try {
        const res = await apiFetch('/api/governance/sweep', { method: 'POST', body: '{}' });
        showToast(`Sweep complete: ${res.sweep.alertsEmitted} new alerts, ${res.sweep.alertsSuppressedByCooldown} suppressed by 24h cooldown.`);
        refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $('signSnapshotBtn').addEventListener('click', async () => {
      try {
        const res = await apiFetch('/api/compliance/snapshot', { method: 'POST', body: '{}' });
        showToast(`Signed SOC2 CC6.1 Snapshot ${res.certificate.id} (${res.certificate.fingerprint})`);
        refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $('createAssetForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      try {
        await apiFetch('/api/assets', {
          method: 'POST',
          body: JSON.stringify({
            manufacturer: fd.get('manufacturer'),
            model: fd.get('model'),
            serialNumber: fd.get('serialNumber'),
            category: fd.get('category'),
            purchasePriceCents: Math.round((Number(fd.get('purchasePriceUsd')) || 0) * 100),
            location: fd.get('location') || 'HQ Vault'
          })
        });
        e.target.reset();
        showToast('Asset registered in inventory.');
        refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $('assignAssetForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      const assetId = fd.get('assetId');
      if (!assetId) return showToast('Select an available asset first.', true);
      try {
        await apiFetch(`/api/assets/${encodeURIComponent(assetId)}/assign`, {
          method: 'POST',
          body: JSON.stringify({
            employeeId: fd.get('employeeId'),
            requireHandoverSignature: fd.get('requireHandoverSignature') === 'on'
          })
        });
        showToast('Asset assigned to employee.');
        refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $('postureForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      const assetId = fd.get('assetId');
      try {
        await apiFetch(`/api/assets/${encodeURIComponent(assetId)}/posture`, {
          method: 'POST',
          body: JSON.stringify({
            diskEncrypted: fd.get('diskEncrypted') === 'on',
            mdmEnrolled: fd.get('mdmEnrolled') === 'on',
            edrActive: fd.get('edrActive') === 'on',
            firewallEnabled: fd.get('firewallEnabled') === 'on',
            osUpToDate: fd.get('osUpToDate') === 'on',
            screenLockMaxSeconds: Number(fd.get('screenLockMaxSeconds') || 180)
          })
        });
        showToast('MDM endpoint posture check-in recorded.');
        refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $('startOffboardingForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      try {
        await apiFetch('/api/offboarding/start', {
          method: 'POST',
          body: JSON.stringify({
            employeeId: fd.get('employeeId'),
            returnSlaDays: Number(fd.get('returnSlaDays') || 14),
            shippingAddress: fd.get('shippingAddress')
          })
        });
        showToast('Offboarding hardware return case created.');
        refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $('portalLinkForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      try {
        const res = await apiFetch('/api/portal-links', {
          method: 'POST',
          body: JSON.stringify({
            employeeId: fd.get('employeeId'),
            pin: fd.get('pin') || undefined
          })
        });
        const box = $('mintedPortalResult');
        box.textContent = `Portal URL: ${window.location.origin}${res.portalLink.portalUrl}\nPIN Protected: ${res.portalLink.pinProtected}`;
        box.classList.remove('hidden');
        showToast('Signed zero-leakage AFEP1 portal link minted.');
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $('wipeForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      const assetId = fd.get('assetId');
      if (!assetId) return showToast('Select a wipe-eligible asset.', true);
      try {
        const res = await apiFetch(`/api/assets/${encodeURIComponent(assetId)}/wipe`, {
          method: 'POST',
          body: JSON.stringify({
            method: fd.get('method'),
            operatorEmail: fd.get('operatorEmail'),
            verifierEmail: fd.get('verifierEmail'),
            wipeLog: fd.get('wipeLog')
          })
        });
        e.target.reset();
        showToast(`Issued NIST 800-88 Wipe Certificate ${res.certificate.id}`);
        refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $('rotateJwksBtn').addEventListener('click', async () => {
      try {
        const res = await apiFetch('/api/jwks/rotate', { method: 'POST', body: '{}' });
        showToast(`Rotated Ed25519 JWKS key to ${res.activeSigningKid}`);
        refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $('vaultForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      try {
        await apiFetch('/api/vault', {
          method: 'POST',
          body: JSON.stringify({
            assetId: fd.get('assetId') || null,
            kind: fd.get('kind'),
            title: fd.get('title'),
            plaintext: fd.get('plaintext')
          })
        });
        e.target.reset();
        showToast('Evidence encrypted with AES-256-GCM AAD.');
        refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $('rotateVaultKeyBtn').addEventListener('click', async () => {
      try {
        const res = await apiFetch('/api/vault/rotate-key', { method: 'POST', body: '{}' });
        showToast(`Rotated Vault KEK to ${res.activeVaultKid} (${res.rewrappedItems} blobs re-wrapped).`);
        refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $('webhookForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      try {
        await apiFetch('/api/webhooks', {
          method: 'POST',
          body: JSON.stringify({ url: fd.get('url'), events: ['*'] })
        });
        e.target.reset();
        showToast('Webhook registered.');
        refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $('verifyAuditBtn').addEventListener('click', async () => {
      try {
        const res = await apiFetch('/api/audit/verify');
        showToast(res.valid ? `Audit chain VERIFIED (${res.checked} entries)` : `TAMPER DETECTED at #${res.brokenAtSeq}`, !res.valid);
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.body.addEventListener('click', async (e) => {
      const exportBtn = e.target.closest('[data-export]');
      if (exportBtn) {
        return downloadAuthenticated(exportBtn.dataset.export);
      }
      const actionBtn = e.target.closest('[data-action]');
      if (!actionBtn) return;
      const action = actionBtn.dataset.action;

      try {
        if (action === 'custody') {
          const res = await apiFetch(`/api/assets/${encodeURIComponent(actionBtn.dataset.id)}/custody`);
          showToast(`${res.assetTag}: ${res.custodyHistory.length} custody events (latest: ${res.custodyHistory[0]?.eventType || 'none'})`);
        } else if (action === 'lost') {
          await apiFetch(`/api/assets/${encodeURIComponent(actionBtn.dataset.id)}/lost-stolen`, {
            method: 'POST',
            body: JSON.stringify({ incidentType: 'LOST', remoteWipeStatus: 'PENDING_REMOTE_WIPE' })
          });
          showToast('Asset flagged LOST_STOLEN — remote wipe required.');
          refreshAll();
        } else if (action === 'receive-return') {
          await apiFetch(`/api/offboarding/${encodeURIComponent(actionBtn.dataset.caseId)}/assets/${encodeURIComponent(actionBtn.dataset.assetId)}/receive`, {
            method: 'POST',
            body: JSON.stringify({ conditionGrade: 'GOOD', notes: 'Checked in at HQ IT bench' })
          });
          showToast('Returned hardware logged — now awaiting NIST 800-88 wipe.');
          refreshAll();
        } else if (action === 'verify-cert') {
          const res = await apiFetch('/api/certificates/verify', {
            method: 'POST',
            body: JSON.stringify({ certificate: actionBtn.dataset.cert })
          });
          showToast(res.valid ? `Ed25519 signature VALID (kid: ${res.kid}, typ: ${res.typ})` : `INVALID: ${res.error}`, !res.valid);
        } else if (action === 'open-cert-html') {
          await downloadAuthenticated(`/api/certificates/${encodeURIComponent(actionBtn.dataset.id)}/html`);
        } else if (action === 'decrypt-vault') {
          const res = await apiFetch(`/api/vault/${encodeURIComponent(actionBtn.dataset.id)}/decrypt`, { method: 'POST', body: '{}' });
          const box = $('decryptedVaultBox');
          box.textContent = `[${res.kind} | ${res.title}]\n${res.plaintext}`;
          box.classList.remove('hidden');
          showToast('Vault item decrypted and logged to SHA-256 audit chain.');
        } else if (action === 'test-webhook') {
          const res = await apiFetch(`/api/webhooks/${encodeURIComponent(actionBtn.dataset.id)}/test`, { method: 'POST', body: '{}' });
          showToast(res.delivery.ok ? `Webhook ping delivered (HTTP ${res.delivery.statusCode})` : `Ping failed: ${res.delivery.error}`, !res.delivery.ok);
          refreshAll();
        }
      } catch (err) {
        showToast(err.message, true);
      }
    });
  }

  bindEvents();
  refreshAll();
})();
