'use strict';

(function () {
  const state = {
    apiKey: '',
    actorEmail: 'architect@apex.example',
    eventSource: null
  };

  const VIEW_TITLES = {
    overview: 'Overview & Infrastructure Governance Posture',
    environments: 'Managed Cloud Environments & Change Freeze Guard',
    plans: 'Terraform / Kubernetes IaC Plan Analyzer & Pre-Apply Gate',
    drifts: 'Live-vs-Desired Cloud Config Drift Radar & Remediation',
    waivers: 'Dual-Control Plan Waivers (Segregation of Duties)',
    vault: 'AES-256-GCM Artifact Vault, Auditor Portals & Ed25519 JWKS',
    ops: 'Compliance Exports, HMAC Webhooks & Tamper-Evident Audit Chain'
  };

  function el(id) {
    return document.getElementById(id);
  }

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function badgeClass(status) {
    const s = String(status || '').toLowerCase();
    if (s === 'clean' || s === 'approved_for_apply' || s === 'gate_passed' || s === 'reconciled' || s === 'approved') {
      return 'badge badge-ok';
    }
    if (s === 'blocked' || s === 'drifted' || s === 'open' || s === 'rejected' || s === 'frozen') {
      return 'badge badge-danger';
    }
    if (s === 'pending' || s === 'waived_ready') {
      return 'badge badge-warn';
    }
    return 'badge badge-info';
  }

  async function apiFetch(url, options = {}) {
    const headers = Object.assign(
      {
        'X-API-Key': state.apiKey,
        'X-Actor-Email': state.actorEmail
      },
      options.headers || {}
    );
    if (options.body && typeof options.body !== 'string') {
      headers['Content-Type'] = 'application/json';
      options.body = JSON.stringify(options.body);
    }
    const res = await fetch(url, { ...options, headers });
    const ct = res.headers.get('content-type') || '';
    const data = ct.includes('application/json') ? await res.json() : await res.text();
    if (!res.ok) {
      const msg = typeof data === 'object' && data.error ? `${data.code || res.status}: ${data.error}` : `HTTP ${res.status}`;
      throw new Error(msg);
    }
    return data;
  }

  function switchView(viewName) {
    document.querySelectorAll('.nav-btn').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.view === viewName);
    });
    document.querySelectorAll('.view').forEach((sec) => {
      sec.classList.toggle('active', sec.id === `view-${viewName}`);
    });
    el('view-title').textContent = VIEW_TITLES[viewName] || 'DriftForge Studio';
  }

  function connectSse() {
    if (state.eventSource) {
      state.eventSource.close();
      state.eventSource = null;
    }
    if (!state.apiKey) return;
    const pill = el('sse-pill');
    const es = new EventSource(`/api/stream?apiKey=${encodeURIComponent(state.apiKey)}`);
    state.eventSource = es;

    es.addEventListener('connected', () => {
      pill.textContent = 'SSE: Live Telemetry';
      pill.classList.add('live');
    });
    es.onerror = () => {
      pill.textContent = 'SSE: Reconnecting...';
      pill.classList.remove('live');
    };
    ['plan.analyzed', 'plan.blocked', 'plan.approved', 'waiver.requested', 'waiver.approved', 'drift.detected', 'drift.reconciled'].forEach((evt) => {
      es.addEventListener(evt, () => {
        refreshAll().catch(() => {});
      });
    });
  }

  async function refreshAll() {
    if (!state.apiKey) return;
    const [overview, envsRes, plansRes, driftsRes, waiversRes, vaultRes, portalsRes] = await Promise.all([
      apiFetch('/api/overview'),
      apiFetch('/api/environments'),
      apiFetch('/api/plans'),
      apiFetch('/api/drifts'),
      apiFetch('/api/waivers'),
      apiFetch('/api/vault/documents'),
      apiFetch('/api/portals')
    ]);

    renderOverview(overview);
    renderEnvironments(envsRes.environments || []);
    renderPlans(plansRes.plans || []);
    renderDrifts(driftsRes.drifts || []);
    renderWaivers(waiversRes.waivers || []);
    renderVault(vaultRes.documents || []);
    renderPortals(portalsRes.portals || []);

    try {
      const [whRes, auditRes] = await Promise.all([
        apiFetch('/api/webhooks'),
        apiFetch('/api/audit?limit=40')
      ]);
      renderWebhooks(whRes.webhooks || []);
      renderAudit(auditRes.entries || []);
    } catch {
      // Lower privilege roles may not view webhooks or full audit
    }
  }

  function renderOverview(data) {
    const p = data.posture;
    el('workspace-subtitle').textContent = `${p.workspaceName} — Role: ${data.role} | ${data.builtinPoliciesCount} Built-in + ${data.customPoliciesCount} Custom Policies`;
    const kpis = [
      { label: 'Posture Score', val: `${p.postureScore}/100 (${p.grade})` },
      { label: 'Environments', val: `${p.environmentsTotal} (${p.frozenEnvironmentsCount} frozen)` },
      { label: 'Blocked Plans', val: String(p.blockedPlansCount) },
      { label: 'Open Drifts', val: `${p.openDriftsCount} (${p.criticalOpenDriftsCount} crit)` },
      { label: 'Pending Waivers', val: String(p.pendingWaiversCount) },
      { label: 'Ed25519 Certs', val: String(p.certificatesIssued) }
    ];
    el('overview-kpis').innerHTML = kpis
      .map((k) => `<div class="kpi-card"><div class="kpi-label">${esc(k.label)}</div><div class="kpi-value">${esc(k.val)}</div></div>`)
      .join('');

    el('overview-plans-body').innerHTML = (data.recentPlans || [])
      .map(
        (pl) => `<tr>
          <td><code>${esc(pl.id)}</code></td>
          <td>${esc(pl.envSlug)}</td>
          <td>${esc(pl.riskScore)} (${esc(pl.grade)})</td>
          <td>${esc(pl.criticalViolations)}</td>
          <td><span class="${badgeClass(pl.status)}">${esc(pl.status)}</span></td>
        </tr>`
      )
      .join('');
  }

  function renderEnvironments(envs) {
    el('envs-table-body').innerHTML = envs
      .map(
        (e) => `<tr>
          <td><strong>${esc(e.slug)}</strong><br><span class="muted">${esc(e.name)}</span></td>
          <td>${esc(e.cloudProvider.toUpperCase())} / ${esc(e.region)}</td>
          <td>${esc(e.tier)}</td>
          <td>${esc(e.maxRiskScore)}</td>
          <td><span class="${badgeClass(e.changeFreezeActive ? 'frozen' : 'clean')}">${e.changeFreezeActive ? 'FROZEN' : 'OPEN'}</span></td>
          <td><span class="${badgeClass(e.lastDriftStatus)}">${esc(e.lastDriftStatus)}</span></td>
          <td><button class="btn btn-secondary btn-sm" data-toggle-freeze="${esc(e.slug)}" data-active="${e.changeFreezeActive ? '0' : '1'}">${e.changeFreezeActive ? 'Lift Freeze' : 'Freeze'}</button></td>
        </tr>`
      )
      .join('');
  }

  function renderPlans(plans) {
    el('plans-table-body').innerHTML = plans
      .map(
        (p) => `<tr>
          <td><code>${esc(p.id)}</code></td>
          <td>${esc(p.envSlug)}</td>
          <td>${esc(p.branch || '')}</td>
          <td>${esc(p.analysis.riskScore)} (${esc(p.analysis.grade)})</td>
          <td>${esc(p.analysis.severityCounts.critical)} crit / ${esc(p.analysis.severityCounts.high)} high</td>
          <td><span class="${badgeClass(p.status)}">${esc(p.status)}</span></td>
          <td>
            ${p.status !== 'approved_for_apply' ? `<button class="btn btn-secondary btn-sm" data-approve-plan="${esc(p.id)}">Approve (DFPA1)</button>` : `<code>${esc(p.approvalCertificateId || 'cert')}</code>`}
          </td>
        </tr>`
      )
      .join('');
  }

  function renderDrifts(drifts) {
    el('drifts-table-body').innerHTML = drifts
      .map(
        (d) => `<tr>
          <td><code>${esc(d.id)}</code></td>
          <td>${esc(d.envSlug)}</td>
          <td>${esc(d.driftScore)}</td>
          <td>${esc(d.counts.modifiedOutOfBand)} / ${esc(d.counts.unmanagedShadow)} / ${esc(d.counts.missingInLive)}</td>
          <td><span class="${badgeClass(d.status)}">${esc(d.status)}</span></td>
          <td><code>${esc(d.certificateId || '—')}</code></td>
          <td>
            ${d.status !== 'reconciled' ? `<button class="btn btn-secondary btn-sm" data-reconcile-drift="${esc(d.id)}">Reconcile (DFDR1)</button>` : 'Done'}
          </td>
        </tr>`
      )
      .join('');
  }

  function renderWaivers(waivers) {
    el('waivers-table-body').innerHTML = waivers
      .map(
        (w) => `<tr>
          <td><code>${esc(w.id)}</code></td>
          <td><code>${esc(w.planId)}</code><br><span class="muted">${esc(w.envSlug)}</span></td>
          <td>${esc(w.riskScore)}</td>
          <td>${esc(w.requestedBy)}</td>
          <td>${esc(w.reviewedBy || '—')}</td>
          <td><span class="${badgeClass(w.status)}">${esc(w.status)}</span></td>
          <td>
            ${
              w.status === 'pending'
                ? `<button class="btn btn-secondary btn-sm" data-review-waiver="${esc(w.id)}" data-decision="approve">Approve</button>
                   <button class="btn btn-danger btn-sm" data-review-waiver="${esc(w.id)}" data-decision="reject">Reject</button>`
                : `<code>${esc(w.certificateId || '—')}</code>`
            }
          </td>
        </tr>`
      )
      .join('');
  }

  function renderVault(docs) {
    el('vault-table-body').innerHTML = docs
      .map(
        (d) => `<tr>
          <td><code>${esc(d.id)}</code></td>
          <td>${esc(d.envSlug)}</td>
          <td>${esc(d.title)}</td>
          <td><code>${esc(d.keyId)}</code></td>
        </tr>`
      )
      .join('');
  }

  function renderPortals(portals) {
    el('portals-table-body').innerHTML = portals
      .map(
        (p) => `<tr>
          <td><code>${esc(p.id)}</code></td>
          <td>${esc(p.envSlug)}</td>
          <td>${esc(p.audienceName)}</td>
          <td><span class="${badgeClass(p.revoked ? 'blocked' : 'approved')}">${p.revoked ? 'REVOKED' : 'ACTIVE'}</span></td>
          <td>${!p.revoked ? `<button class="btn btn-danger btn-sm" data-revoke-portal="${esc(p.id)}">Revoke</button>` : '—'}</td>
        </tr>`
      )
      .join('');
  }

  function renderWebhooks(webhooks) {
    el('webhooks-table-body').innerHTML = webhooks
      .map(
        (w) => `<tr>
          <td><code>${esc(w.id)}</code></td>
          <td>${esc(w.url)}</td>
          <td>${esc(w.format)}</td>
          <td>
            <button class="btn btn-secondary btn-sm" data-test-wh="${esc(w.id)}">Test</button>
            <button class="btn btn-secondary btn-sm" data-rotate-wh="${esc(w.id)}">Rotate</button>
          </td>
        </tr>`
      )
      .join('');
  }

  function renderAudit(entries) {
    el('audit-table-body').innerHTML = entries
      .map(
        (a) => `<tr>
          <td>${esc(a.seq)}</td>
          <td>${esc(a.timestamp)}</td>
          <td><code>${esc(a.action)}</code></td>
          <td>${esc(a.actor)}</td>
          <td>${esc(a.resourceType)}:${esc(a.resourceId || '')}</td>
          <td><code>${esc(String(a.hash || '').slice(0, 14))}...</code></td>
        </tr>`
      )
      .join('');
  }

  // Navigation binding
  el('nav-list').addEventListener('click', (e) => {
    const btn = e.target.closest('[data-view]');
    if (!btn) return;
    switchView(btn.dataset.view);
  });

  // Connect button
  el('btn-connect').addEventListener('click', async () => {
    state.apiKey = el('api-key-input').value.trim();
    state.actorEmail = el('actor-email-input').value.trim() || 'architect@apex.example';
    try {
      await refreshAll();
      connectSse();
      el('overview-action-output').textContent = 'Connected to DriftForge workspace successfully.';
    } catch (err) {
      el('overview-action-output').textContent = `Connection failed: ${err.message}`;
    }
  });

  // Overview Actions
  el('btn-run-sweep').addEventListener('click', async () => {
    try {
      const res = await apiFetch('/api/radar/sweep', { method: 'POST', body: { force: false } });
      el('overview-action-output').textContent = JSON.stringify(res.sweep, null, 2);
      await refreshAll();
    } catch (err) {
      el('overview-action-output').textContent = err.message;
    }
  });

  el('btn-issue-posture').addEventListener('click', async () => {
    try {
      const res = await apiFetch('/api/certificates/posture', { method: 'POST', body: {} });
      el('overview-action-output').textContent = JSON.stringify(res.certificate, null, 2);
      await refreshAll();
    } catch (err) {
      el('overview-action-output').textContent = err.message;
    }
  });

  el('btn-verify-audit-quick').addEventListener('click', async () => {
    try {
      const res = await apiFetch('/api/audit/verify');
      el('overview-action-output').textContent = JSON.stringify(res.verification, null, 2);
    } catch (err) {
      el('overview-action-output').textContent = err.message;
    }
  });

  // Environments & Policies
  el('btn-register-env').addEventListener('click', async () => {
    try {
      const res = await apiFetch('/api/environments', {
        method: 'POST',
        body: {
          slug: el('env-slug').value,
          name: el('env-name').value,
          cloudProvider: el('env-provider').value,
          tier: el('env-tier').value,
          region: el('env-region').value
        }
      });
      el('env-action-output').textContent = JSON.stringify(res.environment, null, 2);
      await refreshAll();
    } catch (err) {
      el('env-action-output').textContent = err.message;
    }
  });

  el('btn-create-policy').addEventListener('click', async () => {
    try {
      const res = await apiFetch('/api/policies', {
        method: 'POST',
        body: {
          ruleId: el('pol-rule-id').value,
          resourceType: el('pol-resource-type').value,
          attributePath: el('pol-attr-path').value,
          operator: el('pol-operator').value,
          expected: el('pol-expected').value
        }
      });
      el('env-action-output').textContent = JSON.stringify(res.policy, null, 2);
      await refreshAll();
    } catch (err) {
      el('env-action-output').textContent = err.message;
    }
  });

  // Plans & CI Gate
  el('btn-submit-plan').addEventListener('click', async () => {
    try {
      const parsed = JSON.parse(el('plan-json-input').value);
      const res = await apiFetch('/api/plans', {
        method: 'POST',
        body: {
          envSlug: el('plan-env-slug').value,
          branch: el('plan-branch').value,
          gitCommit: el('plan-commit').value,
          plan: parsed
        }
      });
      el('plan-action-output').textContent = JSON.stringify(res.plan, null, 2);
      await refreshAll();
    } catch (err) {
      el('plan-action-output').textContent = err.message;
    }
  });

  el('btn-eval-ci-gate').addEventListener('click', async () => {
    try {
      const parsed = JSON.parse(el('plan-json-input').value);
      const res = await apiFetch('/api/ci/plan-gate', {
        method: 'POST',
        body: {
          envSlug: el('plan-env-slug').value,
          plan: parsed
        }
      });
      el('plan-action-output').textContent = JSON.stringify(res, null, 2);
    } catch (err) {
      el('plan-action-output').textContent = err.message;
    }
  });

  // Drift Scan
  el('btn-run-drift-scan').addEventListener('click', async () => {
    try {
      const parsed = JSON.parse(el('drift-snapshot-json').value);
      const res = await apiFetch('/api/drifts/scan', {
        method: 'POST',
        body: {
          envSlug: el('drift-env-slug').value,
          liveSnapshot: parsed
        }
      });
      el('drift-action-output').textContent = JSON.stringify(res.drift, null, 2);
      await refreshAll();
    } catch (err) {
      el('drift-action-output').textContent = err.message;
    }
  });

  // Waiver Request
  el('btn-request-waiver').addEventListener('click', async () => {
    try {
      const res = await apiFetch('/api/waivers', {
        method: 'POST',
        body: {
          planId: el('wvr-plan-id').value.trim(),
          ttlHours: Number(el('wvr-ttl-hours').value) || 24,
          justification: el('wvr-justification').value,
          rollbackPlan: el('wvr-rollback').value
        }
      });
      el('waiver-action-output').textContent = JSON.stringify(res.waiver, null, 2);
      await refreshAll();
    } catch (err) {
      el('waiver-action-output').textContent = err.message;
    }
  });

  // Vault & Portals
  el('btn-store-vault').addEventListener('click', async () => {
    try {
      const res = await apiFetch('/api/vault/documents', {
        method: 'POST',
        body: {
          envSlug: el('vault-env-slug').value,
          title: el('vault-title').value,
          content: el('vault-content').value
        }
      });
      el('vault-portal-output').textContent = JSON.stringify(res.document, null, 2);
      await refreshAll();
    } catch (err) {
      el('vault-portal-output').textContent = err.message;
    }
  });

  el('btn-rotate-vault').addEventListener('click', async () => {
    try {
      const res = await apiFetch('/api/vault/rotate-key', { method: 'POST', body: {} });
      el('vault-portal-output').textContent = JSON.stringify(res, null, 2);
      await refreshAll();
    } catch (err) {
      el('vault-portal-output').textContent = err.message;
    }
  });

  el('btn-create-portal').addEventListener('click', async () => {
    try {
      const res = await apiFetch('/api/portals', {
        method: 'POST',
        body: {
          envSlug: el('portal-env-slug').value,
          audienceName: el('portal-audience').value,
          pin: el('portal-pin').value
        }
      });
      el('vault-portal-output').textContent = JSON.stringify(res, null, 2);
      await refreshAll();
    } catch (err) {
      el('vault-portal-output').textContent = err.message;
    }
  });

  el('btn-rotate-ed25519').addEventListener('click', async () => {
    try {
      const res = await apiFetch('/api/keys/rotate-signing', { method: 'POST', body: {} });
      el('vault-portal-output').textContent = JSON.stringify(res, null, 2);
    } catch (err) {
      el('vault-portal-output').textContent = err.message;
    }
  });

  // Webhooks & Exports
  el('btn-register-webhook').addEventListener('click', async () => {
    try {
      const res = await apiFetch('/api/webhooks', {
        method: 'POST',
        body: {
          url: el('wh-url').value,
          format: el('wh-format').value,
          events: ['*']
        }
      });
      el('ops-export-output').textContent = JSON.stringify(res.webhook, null, 2);
      await refreshAll();
    } catch (err) {
      el('ops-export-output').textContent = err.message;
    }
  });

  // Delegated dynamic table actions
  document.addEventListener('click', async (e) => {
    const freezeBtn = e.target.closest('[data-toggle-freeze]');
    if (freezeBtn) {
      try {
        const slug = freezeBtn.dataset.toggleFreeze;
        const active = freezeBtn.dataset.active === '1';
        const res = await apiFetch(`/api/environments/${encodeURIComponent(slug)}/freeze`, {
          method: 'POST',
          body: { active, reason: active ? 'Manual Studio freeze' : null }
        });
        el('env-action-output').textContent = JSON.stringify(res.environment, null, 2);
        await refreshAll();
      } catch (err) {
        el('env-action-output').textContent = err.message;
      }
      return;
    }

    const approveBtn = e.target.closest('[data-approve-plan]');
    if (approveBtn) {
      try {
        const planId = approveBtn.dataset.approvePlan;
        const res = await apiFetch(`/api/plans/${encodeURIComponent(planId)}/approve`, { method: 'POST', body: {} });
        el('plan-action-output').textContent = JSON.stringify(res.certificate, null, 2);
        await refreshAll();
      } catch (err) {
        el('plan-action-output').textContent = err.message;
      }
      return;
    }

    const recBtn = e.target.closest('[data-reconcile-drift]');
    if (recBtn) {
      try {
        const driftId = recBtn.dataset.reconcileDrift;
        const res = await apiFetch(`/api/drifts/${encodeURIComponent(driftId)}/reconcile`, {
          method: 'POST',
          body: { action: 'terraform_apply', notes: 'Reconciled via DriftForge Studio' }
        });
        el('drift-action-output').textContent = JSON.stringify(res.certificate, null, 2);
        await refreshAll();
      } catch (err) {
        el('drift-action-output').textContent = err.message;
      }
      return;
    }

    const wvrBtn = e.target.closest('[data-review-waiver]');
    if (wvrBtn) {
      try {
        const waiverId = wvrBtn.dataset.reviewWaiver;
        const decision = wvrBtn.dataset.decision;
        const res = await apiFetch(`/api/waivers/${encodeURIComponent(waiverId)}/review`, {
          method: 'POST',
          body: { decision, notes: `Studio ${decision}` }
        });
        el('waiver-action-output').textContent = JSON.stringify(res, null, 2);
        await refreshAll();
      } catch (err) {
        el('waiver-action-output').textContent = err.message;
      }
      return;
    }

    const revPortalBtn = e.target.closest('[data-revoke-portal]');
    if (revPortalBtn) {
      try {
        const pid = revPortalBtn.dataset.revokePortal;
        const res = await apiFetch(`/api/portals/${encodeURIComponent(pid)}/revoke`, { method: 'POST', body: {} });
        el('vault-portal-output').textContent = JSON.stringify(res, null, 2);
        await refreshAll();
      } catch (err) {
        el('vault-portal-output').textContent = err.message;
      }
      return;
    }

    const testWhBtn = e.target.closest('[data-test-wh]');
    if (testWhBtn) {
      try {
        const res = await apiFetch(`/api/webhooks/${encodeURIComponent(testWhBtn.dataset.testWh)}/test`, { method: 'POST', body: {} });
        el('ops-export-output').textContent = JSON.stringify(res.delivery, null, 2);
      } catch (err) {
        el('ops-export-output').textContent = err.message;
      }
      return;
    }

    const rotWhBtn = e.target.closest('[data-rotate-wh]');
    if (rotWhBtn) {
      try {
        const res = await apiFetch(`/api/webhooks/${encodeURIComponent(rotWhBtn.dataset.rotateWh)}/rotate-secret`, { method: 'POST', body: {} });
        el('ops-export-output').textContent = JSON.stringify(res.webhook, null, 2);
      } catch (err) {
        el('ops-export-output').textContent = err.message;
      }
      return;
    }

    const expBtn = e.target.closest('[data-export]');
    if (expBtn) {
      try {
        const url = expBtn.dataset.export;
        const data = await apiFetch(url);
        el('ops-export-output').textContent = typeof data === 'string' ? data.slice(0, 4000) : JSON.stringify(data, null, 2).slice(0, 4000);
      } catch (err) {
        el('ops-export-output').textContent = err.message;
      }
    }
  });
})();
