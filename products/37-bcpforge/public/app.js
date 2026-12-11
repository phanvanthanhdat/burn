'use strict';

(() => {
  const state = {
    apiKey: 'bf_adm_demo_00000000000000000000000000000001',
    dashboard: null,
    services: [],
    drills: [],
    restores: [],
    vaultItems: [],
    actions: [],
    waivers: [],
    certs: [],
    webhooks: [],
    auditEntries: [],
    keys: [],
    eventSource: null
  };

  function el(id) { return document.getElementById(id); }

  function esc(value) {
    return String(value ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function showToast(msg) {
    const t = el('toast');
    t.textContent = msg;
    t.classList.add('show');
    clearTimeout(t._timer);
    t._timer = setTimeout(() => t.classList.remove('show'), 3600);
  }

  async function api(path, options = {}) {
    const headers = {
      'X-API-Key': state.apiKey,
      ...(options.body ? { 'Content-Type': 'application/json' } : {}),
      ...(options.headers || {})
    };
    const res = await fetch(path, {
      method: options.method || 'GET',
      headers,
      body: options.body ? JSON.stringify(options.body) : undefined
    });
    const text = await res.text();
    let data = {};
    try { data = JSON.parse(text); } catch { data = { raw: text }; }
    if (!res.ok) {
      throw new Error(data.message || data.error || `HTTP ${res.status}`);
    }
    return data;
  }

  function badgeHtml(status) {
    const s = String(status || '').toUpperCase();
    let cls = 'badge-info';
    if (s.includes('PASS') || s === 'AUDIT_READY' || s === 'VERIFIED' || s === 'ACTIVE' || s === 'DELIVERED') cls = 'badge-pass';
    else if (s.includes('BREACH') || s.includes('FAIL') || s === 'NON_COMPLIANT' || s === 'P0_CRITICAL') cls = 'badge-fail';
    else if (s.includes('PENDING') || s.includes('ATTENTION') || s === 'IN_PROGRESS' || s === 'P1_HIGH') cls = 'badge-warn';
    return `<span class="badge ${cls}">${esc(s)}</span>`;
  }

  function populateSelects() {
    const svcOptions = state.services.map((s) => `<option value="${esc(s.id)}">${esc(s.name)} (${esc(s.code)})</option>`).join('');
    ['rbk-service', 'drl-service', 'rst-service', 'wvr-service'].forEach((id) => {
      const node = el(id);
      if (node) node.innerHTML = svcOptions;
    });
    const drillNode = el('act-drill');
    if (drillNode) {
      drillNode.innerHTML = '<option value="">None / General</option>' +
        state.drills.map((d) => `<option value="${esc(d.id)}">${esc(d.title)}</option>`).join('');
    }
  }

  function renderOverview() {
    if (!state.dashboard) return;
    const r = state.dashboard.readiness;
    el('workspace-title').textContent = `${state.dashboard.workspace.name} — BCDR Studio`;
    el('role-indicator').textContent = `Role: ${state.dashboard.role} | Kid: ${state.dashboard.activeSigningKid}`;

    el('overview-kpis').innerHTML = [
      { label: 'BCDR Readiness Score', val: `${r.readinessScore}/100`, sub: `Grade ${r.grade} (${r.auditReadyServices}/${r.totalServices} Audit Ready)` },
      { label: 'Certified DR Drills', val: `${r.certifiedDrills}`, sub: `${r.drillPassRate}% SLA Pass Rate` },
      { label: 'Verified Backup Restores', val: `${r.verifiedRestores}`, sub: `${r.restorePassRate}% Checksum & SLA Pass` },
      { label: 'Open / Overdue Actions', val: `${r.openActions} / ${r.overdueActions}`, sub: `${r.activeWaivers} Active Waivers` },
      { label: 'Audit Chain Integrity', val: state.dashboard.auditStatus.valid ? 'INTACT' : 'TAMPERED', sub: `${state.dashboard.auditStatus.checked} SHA-256 linked entries` }
    ].map((k) => `
      <div class="card">
        <div class="kpi-label">${esc(k.label)}</div>
        <div class="kpi-value">${esc(k.val)}</div>
        <div class="kpi-sub">${esc(k.sub)}</div>
      </div>
    `).join('');

    el('framework-tbody').innerHTML = r.frameworks.map((f) => `
      <tr>
        <td><strong>${esc(f.code)}</strong><br><small class="muted">${esc(f.name)}</small></td>
        <td class="mono">${esc(f.coveragePct)}%</td>
        <td>${badgeHtml(f.passing ? 'PASS' : 'GAPS')}</td>
      </tr>
    `).join('');

    el('radar-tbody').innerHTML = r.services.map((s) => `
      <tr>
        <td><strong>${esc(s.serviceName)}</strong><br><small class="muted">${esc(s.code)}</small></td>
        <td><small>${esc(s.tier)}</small></td>
        <td class="mono">${esc(s.score)}/100</td>
        <td>${s.blockers.length ? s.blockers.map((b) => badgeHtml(b)).join(' ') : badgeHtml('AUDIT_READY')}</td>
      </tr>
    `).join('');
  }

  function renderServices() {
    el('services-tbody').innerHTML = state.services.map((s) => `
      <tr>
        <td><strong>${esc(s.name)}</strong><br><small class="mono muted">${esc(s.id)}</small></td>
        <td><small>${esc(s.tier)}</small></td>
        <td class="mono">${esc(s.targetRtoMinutes)}m / ${esc(s.targetRpoMinutes)}m</td>
        <td class="mono">$${esc((Number(s.downtimeCostPerHourCents || 0) / 100).toLocaleString())}</td>
        <td class="mono">${esc(s.primaryRegion)} &rarr; ${esc(s.failoverRegion)}</td>
        <td class="mono">${esc(s.readiness ? s.readiness.score : 0)}/100</td>
        <td>${s.dependencyCheck && s.dependencyCheck.hasMismatch ? badgeHtml('RTO_MISMATCH') : badgeHtml('PASS')}</td>
      </tr>
    `).join('');
  }

  function renderDrills() {
    el('drills-tbody').innerHTML = state.drills.map((d) => {
      const rtoTxt = d.slaMetrics ? `${d.slaMetrics.actualRtoMinutes}m / ${d.targetRtoMinutes}m` : `— / ${d.targetRtoMinutes}m`;
      const rpoTxt = d.slaMetrics ? `${d.slaMetrics.actualRpoMinutes}m / ${d.targetRpoMinutes}m` : `— / ${d.targetRpoMinutes}m`;
      let btns = '';
      if (d.status === 'SCHEDULED') {
        btns += `<button type="button" class="btn btn-sm" data-action="start-drill" data-id="${esc(d.id)}">Start</button> `;
      }
      if (d.status === 'IN_PROGRESS') {
        btns += `<button type="button" class="btn btn-sm" data-action="finish-drill" data-id="${esc(d.id)}">Finish</button> `;
      }
      if (d.status === 'PENDING_SIGNOFF') {
        btns += `<button type="button" class="btn btn-sm" data-action="certify-drill" data-id="${esc(d.id)}">Certify SoD</button> `;
      }
      btns += `<button type="button" class="btn btn-secondary btn-sm" data-action="portal-link" data-id="${esc(d.id)}">Portal Link</button>`;
      return `
        <tr>
          <td><strong>${esc(d.title)}</strong><br><small class="mono muted">${esc(d.id)} &bull; ${esc(d.mode)}</small></td>
          <td>${esc(d.serviceName)}</td>
          <td>${badgeHtml(d.status)}</td>
          <td class="mono">${esc(rtoTxt)}</td>
          <td class="mono">${esc(rpoTxt)}</td>
          <td><small>${esc(d.approverEmail || 'Pending')}<br><span class="mono muted">${esc(d.certificateId || '')}</span></small></td>
          <td>${btns}</td>
        </tr>
      `;
    }).join('');
  }

  function renderRestoresAndVault() {
    el('restores-tbody').innerHTML = state.restores.map((r) => `
      <tr>
        <td><strong>${esc(r.restoreType)}</strong><br><small class="mono muted">${esc(r.id)}</small></td>
        <td>${esc(r.serviceName)}</td>
        <td class="mono">${esc(r.backupSnapshotId)}</td>
        <td class="mono">${esc(r.actualRtoMinutes)}m / ${esc(r.actualRpoMinutes)}m</td>
        <td>${badgeHtml(r.checksumMatched ? 'PASS' : 'FAIL')}</td>
        <td>${badgeHtml(r.status)}</td>
        <td>
          ${r.status === 'PENDING_VERIFICATION' ? `<button type="button" class="btn btn-sm" data-action="certify-restore" data-id="${esc(r.id)}">Certify BCFR1</button>` : '<span class="muted">—</span>'}
        </td>
      </tr>
    `).join('');

    el('vault-tbody').innerHTML = state.vaultItems.map((v) => `
      <tr>
        <td class="mono">${esc(v.id)}</td>
        <td>${esc(v.label)}</td>
        <td class="mono">${esc(v.kid)}</td>
        <td class="mono">${esc(v.byteLength)} B</td>
        <td>${esc(v.createdBy)}</td>
        <td><button type="button" class="btn btn-secondary btn-sm" data-action="decrypt-vault" data-id="${esc(v.id)}">Decrypt</button></td>
      </tr>
    `).join('');
  }

  function renderActionsAndWaivers() {
    el('actions-tbody').innerHTML = state.actions.map((a) => `
      <tr>
        <td><strong>${esc(a.title)}</strong><br><small class="mono muted">${esc(a.id)}</small></td>
        <td>${badgeHtml(a.severity)}</td>
        <td>${esc(a.ownerEmail)}</td>
        <td class="mono">${esc(String(a.dueAt || '').slice(0, 10))}</td>
        <td>${badgeHtml(a.status)}</td>
        <td>
          ${a.status === 'OPEN' || a.status === 'IN_PROGRESS' ? `<button type="button" class="btn btn-sm" data-action="resolve-action" data-id="${esc(a.id)}">Resolve</button>` : ''}
          ${a.status === 'RESOLVED' ? `<button type="button" class="btn btn-sm" data-action="verify-action" data-id="${esc(a.id)}">Verify SoD</button>` : ''}
        </td>
      </tr>
    `).join('');

    el('waivers-tbody').innerHTML = state.waivers.map((w) => `
      <tr>
        <td class="mono">${esc(w.id)}</td>
        <td>${esc(w.serviceName)}</td>
        <td>${esc(w.controlType)}</td>
        <td>${badgeHtml(w.status)}</td>
        <td class="mono">${esc(String(w.expiresAt || '').slice(0, 10))}</td>
        <td>${esc(w.compensatingControl)}</td>
      </tr>
    `).join('');
  }

  function renderExportsAndWebhooks() {
    el('certs-tbody').innerHTML = state.certs.map((c) => `
      <tr>
        <td class="mono">${esc(c.id)}</td>
        <td>${badgeHtml(c.typ)}</td>
        <td class="mono">${esc(c.kid)}</td>
        <td class="mono">${esc(c.fingerprint)}</td>
        <td class="mono">${esc(String(c.issuedAt || '').slice(0, 19))}</td>
        <td><button type="button" class="btn btn-secondary btn-sm" data-action="print-cert" data-id="${esc(c.id)}">Print A4</button></td>
      </tr>
    `).join('');

    el('webhooks-tbody').innerHTML = state.webhooks.map((w) => `
      <tr>
        <td><strong>${esc(w.label)}</strong></td>
        <td class="mono">${esc(w.url)}</td>
        <td>${badgeHtml(w.lastStatus || 'IDLE')}</td>
        <td>${w.hasSecondarySecret ? badgeHtml('ACTIVE') : '<span class="muted">Single</span>'}</td>
        <td>
          <button type="button" class="btn btn-secondary btn-sm" data-action="rotate-wh" data-id="${esc(w.id)}">Rotate Secret</button>
          <button type="button" class="btn btn-danger btn-sm" data-action="delete-wh" data-id="${esc(w.id)}">Delete</button>
        </td>
      </tr>
    `).join('');
  }

  function renderAuditAndKeys() {
    el('audit-tbody').innerHTML = state.auditEntries.map((e) => `
      <tr>
        <td class="mono">${esc(e.seq)}</td>
        <td class="mono">${esc(String(e.ts || '').slice(0, 19))}</td>
        <td class="mono">${esc(e.action)}</td>
        <td>${esc(e.actor)}</td>
        <td class="mono">${esc(e.targetType)}:${esc(e.targetId)}</td>
        <td class="mono">${esc(String(e.hash || '').slice(0, 14))}</td>
      </tr>
    `).join('');

    el('keys-tbody').innerHTML = state.keys.map((k) => `
      <tr>
        <td class="mono">${esc(k.id)}</td>
        <td>${esc(k.label)}</td>
        <td>${badgeHtml(k.role)}</td>
        <td class="mono">${esc(k.prefix)}...</td>
        <td>${badgeHtml(k.active ? 'ACTIVE' : 'REVOKED')}</td>
        <td>${k.active ? `<button type="button" class="btn btn-danger btn-sm" data-action="revoke-key" data-id="${esc(k.id)}">Revoke</button>` : ''}</td>
      </tr>
    `).join('');
  }

  async function refreshAll() {
    try {
      const [dash, svcs, drills, restores, vault, actions, waivers, certs, whs, audit] = await Promise.all([
        api('/api/dashboard'),
        api('/api/services'),
        api('/api/drills'),
        api('/api/restores'),
        api('/api/vault'),
        api('/api/actions'),
        api('/api/waivers'),
        api('/api/certificates'),
        api('/api/webhooks'),
        api('/api/audit?limit=40')
      ]);
      state.dashboard = dash;
      state.services = svcs.services || [];
      state.drills = drills.drills || [];
      state.restores = restores.restores || [];
      state.vaultItems = vault.items || [];
      state.actions = actions.actionItems || [];
      state.waivers = waivers.waivers || [];
      state.certs = certs.certificates || [];
      state.webhooks = whs.webhooks || [];
      state.auditEntries = audit.entries || [];
      el('audit-summary').textContent = `Chain Status: ${audit.verification.valid ? 'VERIFIED INTACT' : 'TAMPERED'} | Entries Checked: ${audit.verification.checked} | Head Hash: ${audit.verification.headHash}`;

      if (dash.role === 'admin') {
        const keyRes = await api('/api/keys');
        state.keys = keyRes.keys || [];
      } else {
        state.keys = [];
      }

      populateSelects();
      renderOverview();
      renderServices();
      renderDrills();
      renderRestoresAndVault();
      renderActionsAndWaivers();
      renderExportsAndWebhooks();
      renderAuditAndKeys();
    } catch (err) {
      showToast(`Error: ${err.message}`);
    }
  }

  function connectSse() {
    if (state.eventSource) state.eventSource.close();
    try {
      const es = new EventSource(`/api/stream?apiKey=${encodeURIComponent(state.apiKey)}`);
      ['drill.started', 'drill.finished', 'drill.certified', 'restore.certified', 'action_item.created'].forEach((evt) => {
        es.addEventListener(evt, () => refreshAll());
      });
      state.eventSource = es;
    } catch {
      // ignore SSE failures in restricted environments
    }
  }

  // Navigation
  el('nav-list').addEventListener('click', (ev) => {
    const btn = ev.target.closest('.nav-btn');
    if (!btn) return;
    const target = btn.getAttribute('data-view');
    document.querySelectorAll('.nav-btn').forEach((b) => b.classList.toggle('active', b === btn));
    document.querySelectorAll('.view').forEach((v) => v.classList.toggle('active', v.id === `view-${target}`));
  });

  el('btn-connect').addEventListener('click', () => {
    state.apiKey = el('api-key-input').value.trim();
    refreshAll();
    connectSse();
    showToast('Connected with updated API key');
  });

  el('btn-run-sweep').addEventListener('click', async () => {
    try {
      const res = await api('/api/governance/sweep', { method: 'POST', body: { force: true } });
      el('sweep-output').textContent = JSON.stringify(res.sweep, null, 2);
      showToast(`Sweep complete: ${res.sweep.emittedCount} alert(s) emitted`);
      await refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  el('btn-issue-posture').addEventListener('click', async () => {
    try {
      const res = await api('/api/certificates/posture', { method: 'POST', body: {} });
      showToast(`Issued Ed25519 Posture Cert ${res.certificate.id}`);
      await refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  // Forms
  el('form-service').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await api('/api/services', {
        method: 'POST',
        body: {
          name: el('svc-name').value,
          tier: el('svc-tier').value,
          targetRtoMinutes: Number(el('svc-rto').value),
          targetRpoMinutes: Number(el('svc-rpo').value),
          downtimeCostPerHourCents: Math.round(Number(el('svc-cost').value || 0) * 100),
          ownerEmail: el('svc-owner').value,
          primaryRegion: el('svc-region').value,
          failoverRegion: el('svc-failover').value
        }
      });
      ev.target.reset();
      showToast('Critical service registered');
      await refreshAll();
    } catch (err) { showToast(err.message); }
  });

  el('form-runbook').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await api('/api/runbooks', {
        method: 'POST',
        body: {
          serviceId: el('rbk-service').value,
          title: el('rbk-title').value,
          scenario: el('rbk-scenario').value,
          steps: [{ title: el('rbk-step').value, role: 'SRE Lead', expectedMinutes: 5 }]
        }
      });
      ev.target.reset();
      showToast('Recovery runbook created');
      await refreshAll();
    } catch (err) { showToast(err.message); }
  });

  el('form-drill').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await api('/api/drills', {
        method: 'POST',
        body: {
          serviceId: el('drl-service').value,
          title: el('drl-title').value,
          mode: el('drl-mode').value,
          facilitatorEmail: el('drl-facilitator').value,
          participants: [{ email: el('drl-participant').value, name: 'DR Participant', role: 'Responder' }]
        }
      });
      ev.target.reset();
      showToast('DR drill scheduled');
      await refreshAll();
    } catch (err) { showToast(err.message); }
  });

  el('form-restore').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const sum = el('rst-checksum').value.trim();
      await api('/api/restores', {
        method: 'POST',
        body: {
          serviceId: el('rst-service').value,
          restoreType: el('rst-type').value,
          backupSnapshotId: el('rst-snap').value,
          restoreDurationSeconds: Number(el('rst-dur').value),
          backupAgeSeconds: Number(el('rst-age').value),
          expectedChecksum: sum,
          restoredChecksum: sum,
          operatorEmail: el('rst-operator').value,
          evidenceTranscript: el('rst-transcript').value
        }
      });
      ev.target.reset();
      showToast('Backup restore logged & encrypted in Vault');
      await refreshAll();
    } catch (err) { showToast(err.message); }
  });

  el('form-action').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await api('/api/actions', {
        method: 'POST',
        body: {
          drillId: el('act-drill').value || undefined,
          title: el('act-title').value,
          severity: el('act-severity').value,
          ownerEmail: el('act-owner').value
        }
      });
      ev.target.reset();
      showToast('Remediation action created');
      await refreshAll();
    } catch (err) { showToast(err.message); }
  });

  el('form-waiver').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await api('/api/waivers', {
        method: 'POST',
        body: {
          serviceId: el('wvr-service').value,
          controlType: el('wvr-control').value,
          reason: el('wvr-reason').value,
          compensatingControl: el('wvr-comp').value
        }
      });
      ev.target.reset();
      showToast('Time-boxed waiver granted');
      await refreshAll();
    } catch (err) { showToast(err.message); }
  });

  el('form-webhook').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await api('/api/webhooks', {
        method: 'POST',
        body: { label: el('wh-label').value, url: el('wh-url').value, events: ['*'] }
      });
      ev.target.reset();
      showToast('Webhook registered');
      await refreshAll();
    } catch (err) { showToast(err.message); }
  });

  el('form-key').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const res = await api('/api/keys', {
        method: 'POST',
        body: { label: el('key-label').value, role: el('key-role').value }
      });
      const box = el('new-key-box');
      box.style.display = 'block';
      box.textContent = `New ${res.key.role} API Key (copy once): ${res.key.rawKey}`;
      ev.target.reset();
      await refreshAll();
    } catch (err) { showToast(err.message); }
  });

  el('btn-rotate-vault').addEventListener('click', async () => {
    try {
      const res = await api('/api/vault/rotate-key', { method: 'POST', body: {} });
      showToast(`Vault KEK rotated to ${res.activeVaultKid} (${res.rewrappedCount} blobs re-wrapped)`);
      await refreshAll();
    } catch (err) { showToast(err.message); }
  });

  el('btn-rotate-jwks').addEventListener('click', async () => {
    try {
      const res = await api('/api/jwks/rotate', { method: 'POST', body: {} });
      showToast(`Ed25519 JWKS rotated to ${res.activeSigningKid}`);
      await refreshAll();
    } catch (err) { showToast(err.message); }
  });

  el('btn-verify-audit').addEventListener('click', async () => {
    try {
      const res = await api('/api/audit/verify');
      el('audit-summary').textContent = `Chain Status: ${res.valid ? 'VERIFIED INTACT' : 'TAMPERED'} | Checked: ${res.checked} | Head: ${res.headHash}`;
      showToast(res.valid ? 'Audit chain verified intact' : 'Audit chain tamper detected!');
    } catch (err) { showToast(err.message); }
  });

  el('export-buttons').addEventListener('click', (ev) => {
    const btn = ev.target.closest('[data-export]');
    if (!btn) return;
    const path = btn.getAttribute('data-export');
    window.open(`${path}?apiKey=${encodeURIComponent(state.apiKey)}`, '_blank', 'noopener');
  });

  // Delegated row actions
  document.addEventListener('click', async (ev) => {
    const btn = ev.target.closest('[data-action]');
    if (!btn) return;
    const action = btn.getAttribute('data-action');
    const id = btn.getAttribute('data-id');
    try {
      if (action === 'start-drill') {
        await api(`/api/drills/${encodeURIComponent(id)}/start`, { method: 'POST', body: {} });
        showToast('Drill stopwatch started');
      } else if (action === 'finish-drill') {
        await api(`/api/drills/${encodeURIComponent(id)}/finish`, {
          method: 'POST',
          body: { measuredRtoSeconds: 480, measuredRpoSeconds: 60 }
        });
        showToast('Drill finished — ready for independent SoD sign-off');
      } else if (action === 'certify-drill') {
        await api(`/api/drills/${encodeURIComponent(id)}/certify`, {
          method: 'POST',
          body: { approverEmail: 'independent.auditor@aegispay.io', approvalNotes: 'Certified via BCDR Studio' }
        });
        showToast('Ed25519 BCFD1 Drill Certificate issued');
      } else if (action === 'portal-link') {
        const res = await api(`/api/drills/${encodeURIComponent(id)}/portal-link`, {
          method: 'POST',
          body: { participantEmail: 'responder@aegispay.io', pin: '4829' }
        });
        const box = el('portal-link-box');
        box.style.display = 'block';
        box.textContent = `Participant Portal Link (PIN: 4829): ${window.location.origin}${res.portalPath} | JTI: ${res.jti}`;
      } else if (action === 'certify-restore') {
        await api(`/api/restores/${encodeURIComponent(id)}/certify`, {
          method: 'POST',
          body: { verifierEmail: 'independent.verifier@aegispay.io', verificationNotes: 'Verified via Studio' }
        });
        showToast('Ed25519 BCFR1 Restore Certificate issued');
      } else if (action === 'decrypt-vault') {
        const res = await api(`/api/vault/${encodeURIComponent(id)}/decrypt`);
        const preview = el('vault-preview');
        preview.style.display = 'block';
        preview.textContent = `[Decrypted ${res.item.id} | KID: ${res.item.kid}]\n${res.item.plaintext}`;
        return;
      } else if (action === 'resolve-action') {
        await api(`/api/actions/${encodeURIComponent(id)}`, {
          method: 'PATCH',
          body: { status: 'RESOLVED', resolutionNotes: 'Mitigated in production' }
        });
        showToast('Action marked RESOLVED');
      } else if (action === 'verify-action') {
        await api(`/api/actions/${encodeURIComponent(id)}`, {
          method: 'PATCH',
          body: { status: 'VERIFIED', verifierEmail: 'ciso.verifier@aegispay.io' }
        });
        showToast('Action independently VERIFIED');
      } else if (action === 'print-cert') {
        window.open(`/api/certificates/${encodeURIComponent(id)}/print.html?apiKey=${encodeURIComponent(state.apiKey)}`, '_blank', 'noopener');
        return;
      } else if (action === 'rotate-wh') {
        await api(`/api/webhooks/${encodeURIComponent(id)}/rotate-secret`, { method: 'POST', body: {} });
        showToast('Dual-secret webhook rotation enabled');
      } else if (action === 'delete-wh') {
        await api(`/api/webhooks/${encodeURIComponent(id)}`, { method: 'DELETE' });
        showToast('Webhook deleted');
      } else if (action === 'revoke-key') {
        await api(`/api/keys/${encodeURIComponent(id)}`, { method: 'DELETE' });
        showToast('API key revoked');
      }
      await refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  refreshAll();
  connectSse();
})();
