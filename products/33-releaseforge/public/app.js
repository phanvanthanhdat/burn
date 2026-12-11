(() => {
  'use strict';

  const state = {
    apiKey: localStorage.getItem('rf_api_key') || 'rlf_adm_demo_releaseforge_master_key_0001',
    workspace: null,
    services: [],
    releases: [],
    freezes: null,
    webhooks: [],
    sse: null
  };

  const $ = (id) => document.getElementById(id);

  function showToast(msg) {
    const t = $('toast');
    t.textContent = msg;
    t.style.display = 'block';
    clearTimeout(t._timer);
    t._timer = setTimeout(() => { t.style.display = 'none'; }, 3200);
  }

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  async function api(path, options = {}) {
    const headers = {
      'X-API-Key': state.apiKey,
      ...(options.body ? { 'Content-Type': 'application/json' } : {}),
      ...(options.headers || {})
    };
    const res = await fetch(path, {
      ...options,
      headers,
      body: options.body ? JSON.stringify(options.body) : undefined
    });
    const text = await res.text();
    let data = null;
    try { data = JSON.parse(text); } catch { data = text; }
    if (!res.ok) {
      throw new Error((data && data.error) || `HTTP ${res.status}`);
    }
    return data;
  }

  function tierPill(tier) {
    const map = { elite: 'pill-green', high: 'pill-blue', medium: 'pill-amber', low: 'pill-red', critical: 'pill-red' };
    return `<span class="pill ${map[tier] || 'pill-blue'}">${esc(tier)}</span>`;
  }

  function statusPill(st) {
    const map = { deployed: 'pill-green', approved: 'pill-blue', pending_cab: 'pill-amber', rolled_back: 'pill-red', failed: 'pill-red', changes_requested: 'pill-red' };
    return `<span class="pill ${map[st] || 'pill-blue'}">${esc(st)}</span>`;
  }

  function connectSse() {
    if (state.sse) state.sse.close();
    const feed = $('sseFeed');
    const es = new EventSource(`/api/stream?apiKey=${encodeURIComponent(state.apiKey)}`);
    state.sse = es;
    const appendLine = (evName, payload) => {
      const line = `[${new Date().toLocaleTimeString()}] ${evName}: ${payload}`;
      feed.textContent = `${line}\n${feed.textContent}`.slice(0, 4000);
    };
    ['connected', 'release.created', 'release.gate_allowed', 'release.gate_blocked', 'cab.approved', 'cab.rejected', 'release.deployed', 'release.rolled_back', 'freeze.activated', 'freeze.override_granted', 'governance.alert'].forEach((ev) => {
      es.addEventListener(ev, (e) => appendLine(ev, e.data));
    });
  }

  async function loadWorkspace() {
    const ws = await api('/api/workspace');
    state.workspace = ws;
    $('wsSubtitle').textContent = `${ws.workspace.name} (${ws.workspace.slug}) • Role: ${ws.auth.role} • Active Ed25519: ${ws.crypto.activeSigningKid}`;
    $('authBadge').textContent = `Connected as ${ws.auth.role}`;
    $('portalPinToggle').checked = Boolean(ws.workspace.portalPinEnabled);
    $('widgetSnippet').textContent = `<script src="${location.origin}/widget/${ws.workspace.slug}.js" async></script>`;
    $('cryptoStatusOut').textContent = JSON.stringify(ws.crypto, null, 2);

    const d = ws.dora;
    $('doraKpis').innerHTML = `
      <div class="card">
        <div class="kpi-label">Deploy Frequency</div>
        <div class="kpi-val">${d.metrics.deploymentFrequency.perWeek}/wk</div>
        <div class="kpi-sub">${tierPill(d.metrics.deploymentFrequency.tier)} • ${d.totals.executedDeployments} prod deploys</div>
      </div>
      <div class="card">
        <div class="kpi-label">Lead Time (Median)</div>
        <div class="kpi-val">${d.metrics.leadTimeForChanges.medianHours ?? 'N/A'}h</div>
        <div class="kpi-sub">${tierPill(d.metrics.leadTimeForChanges.tier)} • p90: ${d.metrics.leadTimeForChanges.p90Hours ?? 'N/A'}h</div>
      </div>
      <div class="card">
        <div class="kpi-label">Change Failure Rate</div>
        <div class="kpi-val">${d.metrics.changeFailureRate.percentage}%</div>
        <div class="kpi-sub">${tierPill(d.metrics.changeFailureRate.tier)} • MTTR: ${d.metrics.meanTimeToRestore.medianMinutes ?? 0}m</div>
      </div>
      <div class="card">
        <div class="kpi-label">SOC2 CC8.1 Certified</div>
        <div class="kpi-val">${d.soc2Cc81.compliancePct}%</div>
        <div class="kpi-sub">${ws.auditCheck.valid ? '<span class="pill pill-green">SHA-256 Verified</span>' : '<span class="pill pill-red">Tampered</span>'} • Overall ${tierPill(d.overallTier)}</div>
      </div>
    `;

    $('serviceDoraTable').innerHTML = d.byService
      .map((s) => `<tr><td><strong>${esc(s.serviceName)}</strong></td><td><code>${esc(s.tier)}</code></td><td>${s.deployments}</td><td>${s.changeFailureRatePct}%</td><td>${s.soc2CertifiedPct}%</td></tr>`)
      .join('');

    $('freezeBanner').innerHTML = ws.freezeStatus.frozen
      ? `<span class="pill pill-red">PROD FREEZE ACTIVE</span> ${esc(ws.freezeStatus.hardFreezes.map((f) => f.name).join(', '))}`
      : `<span class="pill pill-green">PROD DEPLOYMENTS CLEAR</span>`;
  }

  async function loadServices() {
    const res = await api('/api/services');
    state.services = res.services || [];
    $('relServiceId').innerHTML = state.services
      .map((s) => `<option value="${esc(s.id)}">${esc(s.name)} (${esc(s.tier)})</option>`)
      .join('');
    $('servicesTable').innerHTML = state.services
      .map((s) => `<tr>
        <td><strong>${esc(s.name)}</strong><br/><small style="color:var(--muted)">${esc(s.slug)}</small></td>
        <td><code>${esc(s.tier)}</code></td>
        <td>${esc(s.ownerTeam)}</td>
        <td><code>${esc(s.currentProdVersion)}</code></td>
        <td><button class="btn btn-sm ${s.incidentLock ? 'btn-danger' : 'btn-secondary'}" data-toggle-lock="${esc(s.id)}" data-locked="${s.incidentLock ? '1' : '0'}">${s.incidentLock ? 'Unlock P1' : 'Lock P1'}</button></td>
      </tr>`)
      .join('');
  }

  async function loadReleases() {
    const res = await api('/api/releases');
    state.releases = res.releases || [];
    const svcMap = new Map(state.services.map((s) => [s.id, s.name]));

    $('cabReleaseId').innerHTML = state.releases
      .map((r) => `<option value="${esc(r.id)}">${esc(svcMap.get(r.serviceId) || r.serviceId)} ${esc(r.version)} (${esc(r.status)})</option>`)
      .join('');

    $('releasesTable').innerHTML = state.releases
      .map((r) => `<tr>
        <td><strong>${esc(svcMap.get(r.serviceId) || r.serviceId)} ${esc(r.version)}</strong><br/><small>${esc(r.title)}</small></td>
        <td><code>${esc(r.environment)}</code><br/>${tierPill(r.risk ? r.risk.tier : 'low')} (${r.risk ? r.risk.score : 0})</td>
        <td>${statusPill(r.status)}</td>
        <td>${(r.cabApprovals || []).filter((v) => v.revision === r.revision && v.decision === 'approved').length} votes<br/><code>${esc(r.certificate ? r.certificate.fingerprint : 'unsigned')}</code></td>
        <td style="display:flex;gap:5px;flex-wrap:wrap">
          <button class="btn btn-sm btn-secondary" data-gate="${esc(r.id)}">Check Gate</button>
          <button class="btn btn-sm" data-deploy="${esc(r.id)}">Deploy</button>
          ${r.status === 'deployed' ? `<button class="btn btn-sm btn-danger" data-rollback="${esc(r.id)}">Rollback</button>` : ''}
          ${r.status === 'rolled_back' && !r.rollbackVerifiedAt ? `<button class="btn btn-sm btn-secondary" data-verify-rb="${esc(r.id)}">Verify RB</button>` : ''}
        </td>
      </tr>`)
      .join('');

    const pending = state.releases.filter((r) => r.status === 'pending_cab' || r.status === 'changes_requested');
    $('cabQueueTable').innerHTML = (pending.length ? pending : state.releases.slice(0, 5))
      .map((r) => {
        const passed = (r.checklist || []).filter((c) => c.status === 'passed').length;
        const total = (r.checklist || []).length;
        return `<tr>
          <td><strong>${esc(svcMap.get(r.serviceId) || r.serviceId)} ${esc(r.version)}</strong></td>
          <td>${esc(r.authorEmail)}</td>
          <td>${tierPill(r.risk ? r.risk.tier : 'low')} (need ${r.risk ? r.risk.policy.minApprovals : 1})</td>
          <td>${(r.cabApprovals || []).map((v) => `${esc(v.approverEmail)}:${esc(v.decision)}`).join('<br/>') || 'None'}</td>
          <td>${passed}/${total} passed</td>
        </tr>`;
      })
      .join('');
  }

  async function loadFreezes() {
    const res = await api('/api/freezes');
    state.freezes = res;
    $('freezesTable').innerHTML = (res.freezeWindows || [])
      .map((f) => `<tr>
        <td><strong>${esc(f.name)}</strong><br/><small style="color:var(--muted)">${esc(f.reason)}</small></td>
        <td><code>${esc(f.type)}</code> • ${esc((f.environments || []).join(','))}</td>
        <td>${f.type === 'recurring_weekly' ? `Day ${f.startDayUtc} ${esc(f.startTimeUtc)} -> Day ${f.endDayUtc} ${esc(f.endTimeUtc)} UTC` : `${esc(f.startAt)} -> ${esc(f.endAt)}`}</td>
        <td>${f.enabled ? '<span class="pill pill-red">Enabled</span>' : '<span class="pill pill-blue">Disabled</span>'}</td>
        <td><button class="btn btn-sm btn-secondary" data-toggle-frz="${esc(f.id)}" data-enabled="${f.enabled ? '1' : '0'}">${f.enabled ? 'Disable' : 'Enable'}</button></td>
      </tr>`)
      .join('');
  }

  async function loadWebhooks() {
    try {
      const res = await api('/api/webhooks');
      state.webhooks = res.webhooks || [];
      $('webhooksTable').innerHTML = state.webhooks
        .map((w) => `<tr>
          <td><code>${esc(w.url)}</code></td>
          <td>${esc(w.format)}</td>
          <td>${w.hasGraceSecret ? '<span class="pill pill-amber">24h Grace Active</span>' : 'Single Secret'}</td>
          <td><button class="btn btn-sm btn-secondary" data-rotate-wh="${esc(w.id)}">Rotate Secret</button></td>
        </tr>`)
        .join('') || '<tr><td colspan="4" style="color:var(--muted)">No webhooks configured yet.</td></tr>';
    } catch {
      $('webhooksTable').innerHTML = '<tr><td colspan="4" style="color:var(--muted)">Admin/Release Manager key required to view webhooks.</td></tr>';
    }
  }

  async function loadAudit() {
    const res = await api('/api/audit');
    $('auditVerifyOut').textContent = JSON.stringify(res.verification, null, 2);
    $('auditTable').innerHTML = (res.entries || [])
      .map((e) => `<tr>
        <td>${e.seq}</td>
        <td><small>${esc(e.ts)}</small></td>
        <td><code>${esc(e.action)}</code></td>
        <td>${esc(e.actor)}</td>
        <td>${esc(e.targetType)}:${esc(e.targetId)}</td>
        <td><code>${esc(e.hash.slice(0, 14))}…</code></td>
      </tr>`)
      .join('');
  }

  async function refreshAll() {
    try {
      await loadServices();
      await Promise.all([loadWorkspace(), loadReleases(), loadFreezes(), loadWebhooks(), loadAudit()]);
    } catch (err) {
      showToast(`Error: ${err.message}`);
    }
  }

  async function downloadWithAuth(path, filename) {
    const res = await fetch(path, { headers: { 'X-API-Key': state.apiKey } });
    if (!res.ok) throw new Error(`Download failed (${res.status})`);
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  // Navigation
  $('navMenu').addEventListener('click', (e) => {
    const btn = e.target.closest('button[data-view]');
    if (!btn) return;
    document.querySelectorAll('#navMenu button').forEach((b) => b.classList.remove('active'));
    btn.classList.add('active');
    const view = btn.dataset.view;
    document.querySelectorAll('.view').forEach((v) => v.classList.remove('active'));
    $(`view-${view}`).classList.add('active');
    $('viewTitle').textContent = btn.textContent.replace(/^\d+\.\s*/, '');
  });

  $('connectBtn').addEventListener('click', () => {
    state.apiKey = $('apiKeyInput').value.trim();
    localStorage.setItem('rf_api_key', state.apiKey);
    connectSse();
    refreshAll();
    showToast('Reconnected with updated API key');
  });

  $('refreshAllBtn').addEventListener('click', refreshAll);

  $('sweepBtn').addEventListener('click', async () => {
    try {
      const r = await api('/api/radar/tick', { method: 'POST', body: {} });
      showToast(`Sweep complete: ${r.emittedCount} alerts emitted, ${r.suppressedCount} suppressed`);
      await refreshAll();
    } catch (err) { showToast(err.message); }
  });

  $('createReleaseBtn').addEventListener('click', async () => {
    try {
      const r = await api('/api/releases', {
        method: 'POST',
        body: {
          serviceId: $('relServiceId').value,
          version: $('relVersion').value,
          title: $('relTitle').value,
          environment: $('relEnv').value,
          changeType: $('relType').value,
          blastRadius: $('relBlast').value,
          authorEmail: $('relAuthor').value,
          linesChanged: Number($('relLines').value) || 0,
          rollbackPlan: $('relRollbackPlan').value,
          publicReleaseNotes: $('relPublicNotes').value,
          customerNotesPublished: Boolean($('relPublicNotes').value.trim())
        }
      });
      showToast(`Created release ${r.release.version} (Risk: ${r.release.risk.tier})`);
      await refreshAll();
    } catch (err) { showToast(err.message); }
  });

  $('releasesTable').addEventListener('click', async (e) => {
    const gateId = e.target.dataset.gate;
    const deployId = e.target.dataset.deploy;
    const rbId = e.target.dataset.rollback;
    const verifyRbId = e.target.dataset.verifyRb;
    try {
      if (gateId) {
        const res = await api(`/api/releases/${encodeURIComponent(gateId)}/gate`, { method: 'POST', body: {} });
        $('gateResultCard').style.display = 'block';
        $('gateResultPre').textContent = JSON.stringify(res, null, 2);
        showToast(`CI Gate decision: ${res.decision}`);
      } else if (deployId) {
        const res = await api(`/api/releases/${encodeURIComponent(deployId)}/deploy`, { method: 'POST', body: { outcome: 'deployed' } });
        showToast(`Deployed ${res.release.version}!`);
        await refreshAll();
      } else if (rbId) {
        await api(`/api/releases/${encodeURIComponent(rbId)}/rollback`, { method: 'POST', body: { reason: 'Manual rollback from studio' } });
        showToast('Release rolled back');
        await refreshAll();
      } else if (verifyRbId) {
        await api(`/api/releases/${encodeURIComponent(verifyRbId)}/rollback/verify`, { method: 'POST', body: { notes: 'Verified in Studio' } });
        showToast('Rollback verified for SOC2 CC8.1');
        await refreshAll();
      }
    } catch (err) { showToast(err.message); }
  });

  async function submitCab(decision) {
    try {
      const id = $('cabReleaseId').value;
      const res = await api(`/api/releases/${encodeURIComponent(id)}/cab/decide`, {
        method: 'POST',
        body: {
          approverEmail: $('cabEmail').value,
          approverRole: $('cabRole').value,
          decision,
          comment: $('cabComment').value
        }
      });
      showToast(`CAB ${decision} recorded (quorumMet=${res.cabStatus.quorumMet})`);
      await refreshAll();
    } catch (err) { showToast(err.message); }
  }

  $('cabApproveBtn').addEventListener('click', () => submitCab('approved'));
  $('cabRejectBtn').addEventListener('click', () => submitCab('rejected'));
  $('cabInviteBtn').addEventListener('click', async () => {
    try {
      const id = $('cabReleaseId').value;
      const res = await api(`/api/releases/${encodeURIComponent(id)}/cab/invite`, {
        method: 'POST',
        body: { approverEmail: $('cabEmail').value, approverRole: $('cabRole').value }
      });
      $('cabInviteOut').style.display = 'block';
      $('cabInviteOut').textContent = `1-Click CAB Link: ${location.origin}${res.portalPath}\nJTI: ${res.jti}`;
      showToast('CAB magic link generated');
    } catch (err) { showToast(err.message); }
  });

  $('createFreezeBtn').addEventListener('click', async () => {
    try {
      await api('/api/freezes', {
        method: 'POST',
        body: {
          name: $('frzName').value,
          type: $('frzType').value,
          severity: $('frzSeverity').value,
          startAt: $('frzStart').value || new Date().toISOString(),
          endAt: $('frzEnd').value || new Date(Date.now() + 86400000).toISOString(),
          reason: $('frzReason').value
        }
      });
      showToast('Freeze window added');
      await refreshAll();
    } catch (err) { showToast(err.message); }
  });

  $('freezesTable').addEventListener('click', async (e) => {
    const id = e.target.dataset.toggleFrz;
    if (!id) return;
    try {
      const currentlyEnabled = e.target.dataset.enabled === '1';
      await api(`/api/freezes/${encodeURIComponent(id)}`, { method: 'PATCH', body: { enabled: !currentlyEnabled } });
      showToast('Freeze window updated');
      await refreshAll();
    } catch (err) { showToast(err.message); }
  });

  $('grantOverrideBtn').addEventListener('click', async () => {
    try {
      await api('/api/freezes/override', {
        method: 'POST',
        body: {
          incidentRef: $('ovIncident').value,
          durationMinutes: Number($('ovDuration').value) || 60,
          justification: $('ovJustification').value
        }
      });
      showToast('Break-glass override granted & audited');
      await refreshAll();
    } catch (err) { showToast(err.message); }
  });

  $('createServiceBtn').addEventListener('click', async () => {
    try {
      await api('/api/services', {
        method: 'POST',
        body: { name: $('svcName').value, tier: $('svcTier').value, ownerTeam: $('svcOwner').value }
      });
      showToast('Service created');
      await refreshAll();
    } catch (err) { showToast(err.message); }
  });

  $('servicesTable').addEventListener('click', async (e) => {
    const id = e.target.dataset.toggleLock;
    if (!id) return;
    try {
      const locked = e.target.dataset.locked === '1';
      await api(`/api/services/${encodeURIComponent(id)}`, { method: 'PATCH', body: { incidentLock: !locked } });
      showToast('Service incident lock toggled');
      await refreshAll();
    } catch (err) { showToast(err.message); }
  });

  $('savePortalSettingsBtn').addEventListener('click', async () => {
    try {
      const body = { portalPinEnabled: $('portalPinToggle').checked };
      if ($('portalPinValue').value.trim().length >= 4) body.portalPin = $('portalPinValue').value.trim();
      await api('/api/workspace/portal-settings', { method: 'PATCH', body });
      showToast('Portal settings saved');
      await refreshAll();
    } catch (err) { showToast(err.message); }
  });

  $('createKeyBtn').addEventListener('click', async () => {
    try {
      const res = await api('/api/keys', { method: 'POST', body: { name: $('keyName').value, role: $('keyRole').value } });
      $('newKeyOut').style.display = 'block';
      $('newKeyOut').textContent = `Copy once:\n${res.apiKey.rawKey}`;
      showToast('Scoped RBAC API key created');
    } catch (err) { showToast(err.message); }
  });

  $('rotateSigningBtn').addEventListener('click', async () => {
    try {
      const res = await api('/api/crypto/rotate-signing-key', { method: 'POST', body: {} });
      $('cryptoStatusOut').textContent = JSON.stringify(res, null, 2);
      showToast(`Rotated Ed25519 key to ${res.activeKid}`);
    } catch (err) { showToast(err.message); }
  });

  $('rotateVaultBtn').addEventListener('click', async () => {
    try {
      const res = await api('/api/crypto/rotate-vault-key', { method: 'POST', body: {} });
      $('cryptoStatusOut').textContent = JSON.stringify(res, null, 2);
      showToast(`Re-wrapped ${res.rewrappedCount} encrypted artifacts`);
    } catch (err) { showToast(err.message); }
  });

  $('createWebhookBtn').addEventListener('click', async () => {
    try {
      await api('/api/webhooks', { method: 'POST', body: { url: $('whUrl').value, format: $('whFormat').value } });
      showToast('Webhook registered');
      await loadWebhooks();
    } catch (err) { showToast(err.message); }
  });

  $('webhooksTable').addEventListener('click', async (e) => {
    const id = e.target.dataset.rotateWh;
    if (!id) return;
    try {
      await api(`/api/webhooks/${encodeURIComponent(id)}/rotate-secret`, { method: 'POST', body: {} });
      showToast('Webhook secret rotated with 24h grace');
      await loadWebhooks();
    } catch (err) { showToast(err.message); }
  });

  $('verifyAuditBtn').addEventListener('click', async () => {
    try {
      const res = await api('/api/audit/verify');
      $('auditVerifyOut').textContent = JSON.stringify(res, null, 2);
      showToast(res.valid ? 'SHA-256 audit chain verified' : 'TAMPER DETECTED!');
    } catch (err) { showToast(err.message); }
  });

  $('exportSoc2HtmlBtn').addEventListener('click', async () => {
    try {
      const res = await fetch('/api/export/soc2-pack.html?mode=executive', { headers: { 'X-API-Key': state.apiKey } });
      const html = await res.text();
      const w = window.open('', '_blank');
      if (w) { w.document.write(html); w.document.close(); }
    } catch (err) { showToast(err.message); }
  });

  $('exportReleasesCsvBtn').addEventListener('click', () => downloadWithAuth('/api/export/releases.csv', 'releaseforge-releases.csv').catch((e) => showToast(e.message)));
  $('exportDoraCsvBtn').addEventListener('click', () => downloadWithAuth('/api/export/dora.csv', 'releaseforge-dora.csv').catch((e) => showToast(e.message)));
  $('exportAuditCsvBtn').addEventListener('click', () => downloadWithAuth('/api/export/audit.csv', 'releaseforge-audit.csv').catch((e) => showToast(e.message)));
  $('exportForensicBtn').addEventListener('click', () => downloadWithAuth('/api/export/forensic.json', 'releaseforge-forensic.json').catch((e) => showToast(e.message)));

  $('apiKeyInput').value = state.apiKey;
  connectSse();
  refreshAll();
})();
