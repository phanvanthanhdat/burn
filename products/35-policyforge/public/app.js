'use strict';

(() => {
  const state = {
    apiKey: document.getElementById('apiKeyInput').value.trim(),
    activeView: 'overview',
    overview: null,
    policies: [],
    campaigns: [],
    employees: [],
    waivers: [],
    annexes: [],
    apiKeys: [],
    webhooks: [],
    audit: null,
    sse: null
  };

  const VIEW_TITLES = {
    overview: 'Executive Policy Compliance Posture',
    policies: 'Policy Studio, Semantic Versions & Diffs',
    campaigns: 'Attestation Campaigns & Staff Directory',
    waivers: 'Exception Waivers (SoD & Dual-Control)',
    annexes: 'Confidential Policy Annex Vault (AES-256-GCM)',
    integrations: 'Scoped API Keys, Webhooks & Compliance Widget',
    audit: 'Tamper-Evident Audit Chain & SOC2 CC1.4 Exports'
  };

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function showToast(msg) {
    const el = document.getElementById('toast');
    el.textContent = msg;
    el.classList.remove('hidden');
    clearTimeout(showToast._t);
    showToast._t = setTimeout(() => el.classList.add('hidden'), 3200);
  }

  async function api(path, opts = {}) {
    const headers = {
      Authorization: `Bearer ${state.apiKey}`,
      ...(opts.body ? { 'Content-Type': 'application/json' } : {}),
      ...(opts.headers || {})
    };
    const res = await fetch(path, {
      method: opts.method || 'GET',
      headers,
      body: opts.body ? JSON.stringify(opts.body) : undefined
    });
    const text = await res.text();
    let data = null;
    try { data = JSON.parse(text); } catch { data = text; }
    if (!res.ok) {
      throw new Error((data && (data.message || data.error)) || `HTTP ${res.status}`);
    }
    return data;
  }

  function connectSse() {
    if (state.sse) {
      state.sse.close();
      state.sse = null;
    }
    const badge = document.getElementById('sseStatus');
    const es = new EventSource(`/api/events?apiKey=${encodeURIComponent(state.apiKey)}`);
    state.sse = es;
    es.addEventListener('connected', () => {
      badge.textContent = 'SSE: Live';
      badge.className = 'badge badge-ok';
    });
    ['policy.created', 'policy.published', 'campaign.launched', 'policy.acknowledged', 'waiver.updated', 'governance.swept'].forEach((ev) => {
      es.addEventListener(ev, () => {
        refreshAll().catch(() => {});
      });
    });
    es.onerror = () => {
      badge.textContent = 'SSE: Reconnecting';
      badge.className = 'badge badge-warn';
    };
  }

  function switchView(view) {
    state.activeView = view;
    document.getElementById('viewTitle').textContent = VIEW_TITLES[view] || 'PolicyForge';
    document.querySelectorAll('#mainNav button').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.view === view);
    });
    document.querySelectorAll('.view-panel').forEach((sec) => {
      sec.classList.toggle('hidden', sec.id !== `view-${view}`);
    });
  }

  function renderOverview() {
    const ov = state.overview;
    if (!ov) return;
    document.getElementById('roleStatus').textContent = `Connected (${ov.role})`;
    document.getElementById('workspaceSubtitle').textContent =
      `${ov.workspace.name} · Active Ed25519 Kid: ${ov.activeSigningKid} · Audit Chain: ${ov.auditChain.valid ? 'VERIFIED' : 'TAMPERED'}`;

    const p = ov.posture;
    document.getElementById('overviewKpis').innerHTML = `
      <div class="card"><div class="kpi-label">Compliance Rate</div><div class="kpi-val">${esc(p.acknowledgements.completionPct)}%</div><div class="kpi-sub">${esc(p.acknowledgements.acknowledged)} / ${esc(p.acknowledgements.totalAssignments)} acknowledged</div></div>
      <div class="card"><div class="kpi-label">Published Policies</div><div class="kpi-val">${esc(p.policies.published)}</div><div class="kpi-sub">${esc(p.policies.reviewDueSoon)} due review soon · ${esc(p.policies.overdueReview)} overdue</div></div>
      <div class="card"><div class="kpi-label">Active Waivers</div><div class="kpi-val">${esc(p.waivers.active)}</div><div class="kpi-sub">${esc(p.waivers.pending)} pending approval</div></div>
      <div class="card"><div class="kpi-label">Overdue Sign-Offs</div><div class="kpi-val">${esc(p.acknowledgements.overdue)}</div><div class="kpi-sub">${esc(p.acknowledgements.receiptsIssued)} Ed25519 PFPA1 receipts</div></div>
    `;

    document.getElementById('deptPostureList').innerHTML = p.departmentPosture.map((d) => `
      <div style="margin-bottom:10px;">
        <div class="actions-inline" style="justify-content:space-between;">
          <strong>${esc(d.department)}</strong>
          <span class="meta">${esc(d.acknowledged)}/${esc(d.total)} (${esc(d.completionPct)}%)</span>
        </div>
        <div class="bar-track"><div class="bar-fill" style="width:${Math.min(100, Number(d.completionPct) || 0)}%"></div></div>
      </div>
    `).join('') || '<div class="meta">No assignments yet.</div>';

    document.getElementById('reviewRadarTable').innerHTML = `<table>
      <thead><tr><th>Policy</th><th>Version</th><th>Days Left</th><th>Status</th></tr></thead>
      <tbody>${ov.reviewRadar.items.map((i) => `<tr>
        <td>${esc(i.title)}</td>
        <td>v${esc(i.currentVersion)}</td>
        <td>${esc(i.daysRemaining)}d</td>
        <td><span class="badge ${i.reviewStatus === 'HEALTHY' ? 'badge-ok' : (i.reviewStatus === 'REVIEW_DUE_SOON' ? 'badge-warn' : 'badge-danger')}">${esc(i.reviewStatus)}</span></td>
      </tr>`).join('')}</tbody>
    </table>`;

    document.getElementById('recentAuditTable').innerHTML = `<table>
      <thead><tr><th>Seq</th><th>Action</th><th>Actor</th><th>Target</th><th>Timestamp</th></tr></thead>
      <tbody>${ov.recentAudit.map((e) => `<tr>
        <td>#${esc(e.seq)}</td>
        <td><code>${esc(e.action)}</code></td>
        <td>${esc(e.actor)}</td>
        <td>${esc(e.targetType)}:${esc(e.targetId)}</td>
        <td>${esc(e.ts.slice(0, 19).replace('T', ' '))}</td>
      </tr>`).join('')}</tbody>
    </table>`;
  }

  function populateSelects() {
    const policyOptions = state.policies.map((p) => `<option value="${esc(p.id)}">${esc(p.title)} (v${esc(p.currentVersion || 'DRAFT')})</option>`).join('');
    ['publishPolicySelect', 'waiverPolicySelect', 'annexPolicySelect'].forEach((id) => {
      const el = document.getElementById(id);
      if (el) el.innerHTML = policyOptions;
    });
    const empSelect = document.getElementById('portalEmployeeSelect');
    if (empSelect) {
      empSelect.innerHTML = state.employees
        .filter((e) => e.status !== 'TERMINATED')
        .map((e) => `<option value="${esc(e.email)}">${esc(e.fullName)} (${esc(e.email)})</option>`)
        .join('');
    }
  }

  function renderPolicies() {
    document.getElementById('policiesTable').innerHTML = `<table>
      <thead><tr><th>Policy</th><th>Version</th><th>Frameworks</th><th>Audience</th><th>Status</th><th>Actions</th></tr></thead>
      <tbody>${state.policies.map((p) => `<tr>
        <td><strong>${esc(p.title)}</strong><div class="meta">${esc(p.slug)} · Owner: ${esc(p.ownerEmail)}</div></td>
        <td>v${esc(p.currentVersion || p.latestDraftVersion || '1.0.0')} (${esc((p.versions || []).length)} revs)</td>
        <td>${esc((p.frameworks || []).join(', '))}</td>
        <td>${esc(p.audience?.scope === 'ALL' ? 'All Staff' : (p.audience?.departments || []).join(', '))}</td>
        <td><span class="badge ${p.status === 'PUBLISHED' ? 'badge-ok' : 'badge-warn'}">${esc(p.status)}</span></td>
        <td class="actions-inline">
          ${(p.versions || []).length >= 2 ? `<button class="btn btn-secondary btn-sm" data-action="diff-policy" data-id="${esc(p.id)}">View Diff</button>` : ''}
          ${p.status !== 'RETIRED' ? `<button class="btn btn-danger btn-sm" data-action="retire-policy" data-id="${esc(p.id)}">Retire</button>` : ''}
        </td>
      </tr>`).join('')}</tbody>
    </table>`;
  }

  function renderCampaignsAndStaff() {
    document.getElementById('campaignsTable').innerHTML = `<table>
      <thead><tr><th>Campaign</th><th>Type</th><th>Completion</th><th>Overdue</th><th>Status</th><th>Actions</th></tr></thead>
      <tbody>${state.campaigns.map((c) => `<tr>
        <td><strong>${esc(c.name)}</strong><div class="meta">Due: ${esc(c.dueAt.slice(0, 10))}</div></td>
        <td>${esc(c.type)}</td>
        <td>${esc(c.metrics.acknowledged)}/${esc(c.metrics.total)} (${esc(c.metrics.completionPct)}%)</td>
        <td>${esc(c.metrics.overdue)}</td>
        <td><span class="badge ${c.status === 'CLOSED' ? 'badge-info' : 'badge-ok'}">${esc(c.status)}</span></td>
        <td>
          ${c.status === 'ACTIVE' ? `<button class="btn btn-secondary btn-sm" data-action="close-campaign" data-id="${esc(c.id)}">Close &amp; Certify PFCP1</button>` : `<code>${esc(c.certificateFingerprint || '')}</code>`}
        </td>
      </tr>`).join('')}</tbody>
    </table>`;

    document.getElementById('employeesTable').innerHTML = `<table>
      <thead><tr><th>Employee</th><th>Department</th><th>Status</th><th>Acknowledgements</th></tr></thead>
      <tbody>${state.employees.map((e) => `<tr>
        <td><strong>${esc(e.fullName)}</strong><div class="meta">${esc(e.email)}</div></td>
        <td>${esc(e.department)}</td>
        <td><span class="badge ${e.status === 'ACTIVE' ? 'badge-ok' : (e.status === 'ONBOARDING' ? 'badge-info' : 'badge-danger')}">${esc(e.status)}</span></td>
        <td>${esc(e.assignmentsAcknowledged)} / ${esc(e.assignmentsTotal)}</td>
      </tr>`).join('')}</tbody>
    </table>`;
  }

  function renderWaivers() {
    document.getElementById('waiversTable').innerHTML = `<table>
      <thead><tr><th>Policy &amp; Requester</th><th>Risk &amp; Controls</th><th>Status</th><th>Expires</th><th>Actions</th></tr></thead>
      <tbody>${state.waivers.map((w) => `<tr>
        <td><strong>${esc(w.policyTitle)}</strong><div class="meta">${esc(w.requesterEmail)} · ${esc(w.scopeTarget)}</div></td>
        <td><span class="badge ${w.riskLevel === 'HIGH' || w.riskLevel === 'CRITICAL' ? 'badge-danger' : 'badge-warn'}">${esc(w.riskLevel)}</span>
          <div class="meta">${esc((w.compensatingControls || []).join(' • '))}</div></td>
        <td><span class="badge ${w.status === 'APPROVED' ? 'badge-ok' : (w.status.startsWith('PENDING') ? 'badge-warn' : 'badge-danger')}">${esc(w.status)}</span>
          <div class="meta">Approvals: ${esc((w.approvals || []).length)}/${esc(w.requiredApprovals)}</div></td>
        <td>${esc((w.expiresAt || '').slice(0, 10))}</td>
        <td class="actions-inline">
          ${w.status.startsWith('PENDING') ? `<button class="btn btn-sm" data-action="approve-waiver" data-id="${esc(w.id)}">Approve</button><button class="btn btn-danger btn-sm" data-action="reject-waiver" data-id="${esc(w.id)}">Reject</button>` : ''}
          ${w.status === 'APPROVED' ? `<button class="btn btn-danger btn-sm" data-action="revoke-waiver" data-id="${esc(w.id)}">Revoke</button>` : ''}
        </td>
      </tr>`).join('')}</tbody>
    </table>`;
  }

  function renderAnnexes() {
    document.getElementById('annexesTable').innerHTML = `<table>
      <thead><tr><th>Title</th><th>Policy</th><th>Vault Key</th><th>Size</th><th>Actions</th></tr></thead>
      <tbody>${state.annexes.map((a) => `<tr>
        <td><strong>${esc(a.title)}</strong><div class="meta">${esc(a.classification)}</div></td>
        <td>${esc(a.policySlug)}</td>
        <td><code>${esc(a.vaultKid)}</code></td>
        <td>${esc(a.sizeBytes)} B</td>
        <td><button class="btn btn-secondary btn-sm" data-action="decrypt-annex" data-id="${esc(a.id)}">Decrypt (Audited)</button></td>
      </tr>`).join('')}</tbody>
    </table>`;
  }

  function renderIntegrations() {
    document.getElementById('apiKeysTable').innerHTML = `<table>
      <thead><tr><th>Name</th><th>Role</th><th>Prefix</th><th>Status</th><th>Action</th></tr></thead>
      <tbody>${state.apiKeys.map((k) => `<tr>
        <td>${esc(k.name)}</td>
        <td>${esc(k.role)}</td>
        <td><code>${esc(k.prefix)}...</code></td>
        <td><span class="badge ${k.active ? 'badge-ok' : 'badge-danger'}">${k.active ? 'ACTIVE' : 'REVOKED'}</span></td>
        <td>${k.active ? `<button class="btn btn-danger btn-sm" data-action="revoke-key" data-id="${esc(k.id)}">Revoke</button>` : '—'}</td>
      </tr>`).join('')}</tbody>
    </table>`;

    document.getElementById('webhooksTable').innerHTML = `<table>
      <thead><tr><th>Endpoint URL</th><th>Last Status</th><th>Actions</th></tr></thead>
      <tbody>${state.webhooks.map((w) => `<tr>
        <td><code>${esc(w.url)}</code></td>
        <td>${esc(w.lastStatus || 'IDLE')}</td>
        <td class="actions-inline">
          <button class="btn btn-secondary btn-sm" data-action="test-webhook" data-id="${esc(w.id)}">Test</button>
          <button class="btn btn-secondary btn-sm" data-action="rotate-webhook" data-id="${esc(w.id)}">Rotate Secret</button>
          <button class="btn btn-danger btn-sm" data-action="delete-webhook" data-id="${esc(w.id)}">Delete</button>
        </td>
      </tr>`).join('') || '<tr><td colspan="3" class="meta">No webhooks configured.</td></tr>'}</tbody>
    </table>`;

    const origin = window.location.origin;
    document.getElementById('widgetSnippetBox').textContent =
      `<script src="${origin}/widget.js" data-policyforge-url="${origin}" async></script>`;
  }

  function renderAudit() {
    if (!state.audit) return;
    const v = state.audit.verification;
    document.getElementById('auditChainBanner').innerHTML =
      `<span class="badge ${v.valid ? 'badge-ok' : 'badge-danger'}">${v.valid ? 'SHA-256 CHAIN VERIFIED' : 'CHAIN TAMPER DETECTED'}</span> <span class="meta">Checked ${esc(v.checked)} entries · Head: <code>${esc(v.headHash || 'GENESIS')}</code></span>`;
    document.getElementById('auditFullTable').innerHTML = `<table>
      <thead><tr><th>Seq</th><th>Timestamp</th><th>Action</th><th>Actor</th><th>Target</th><th>Hash</th></tr></thead>
      <tbody>${state.audit.entries.slice(0, 60).map((e) => `<tr>
        <td>#${esc(e.seq)}</td>
        <td>${esc(e.ts.slice(0, 19).replace('T', ' '))}</td>
        <td><code>${esc(e.action)}</code></td>
        <td>${esc(e.actor)}</td>
        <td>${esc(e.targetType)}:${esc(e.targetId)}</td>
        <td><code>${esc(e.hash.slice(0, 16))}...</code></td>
      </tr>`).join('')}</tbody>
    </table>`;
  }

  async function refreshAll() {
    const [ov, pol, cmp, emp, wav, anx, aud] = await Promise.all([
      api('/api/overview'),
      api('/api/policies'),
      api('/api/campaigns'),
      api('/api/employees'),
      api('/api/waivers'),
      api('/api/annexes'),
      api('/api/audit')
    ]);
    state.overview = ov;
    state.policies = pol.policies || [];
    state.campaigns = cmp.campaigns || [];
    state.employees = emp.employees || [];
    state.waivers = wav.waivers || [];
    state.annexes = anx.annexes || [];
    state.audit = aud;

    if (ov.role === 'admin') {
      const kRes = await api('/api/keys');
      state.apiKeys = kRes.apiKeys || [];
    }
    if (['admin', 'compliance_lead'].includes(ov.role)) {
      const wRes = await api('/api/webhooks');
      state.webhooks = wRes.webhooks || [];
    }

    populateSelects();
    renderOverview();
    renderPolicies();
    renderCampaignsAndStaff();
    renderWaivers();
    renderAnnexes();
    renderIntegrations();
    renderAudit();
  }

  // Navigation
  document.getElementById('mainNav').addEventListener('click', (e) => {
    const btn = e.target.closest('button[data-view]');
    if (btn) switchView(btn.dataset.view);
  });

  document.getElementById('connectBtn').addEventListener('click', async () => {
    state.apiKey = document.getElementById('apiKeyInput').value.trim();
    try {
      await refreshAll();
      connectSse();
      showToast('Connected to PolicyForge workspace');
    } catch (err) {
      showToast(`Connection failed: ${err.message}`);
    }
  });

  document.getElementById('refreshBtn').addEventListener('click', () => {
    refreshAll().then(() => showToast('Refreshed')).catch((err) => showToast(err.message));
  });

  document.getElementById('runSweepBtn').addEventListener('click', async () => {
    try {
      const res = await api('/api/sweep', { method: 'POST', body: { force: true } });
      showToast(`Sweep complete: ${res.alertsCount} alerts, ${res.expiredWaiverIds.length} waivers expired`);
      await refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  // Forms
  document.getElementById('createPolicyForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await api('/api/policies', {
        method: 'POST',
        body: {
          title: fd.get('title'),
          category: fd.get('category'),
          frameworks: String(fd.get('frameworks') || 'SOC2').split(',').map((s) => s.trim()).filter(Boolean),
          ownerEmail: fd.get('ownerEmail'),
          contentMarkdown: fd.get('contentMarkdown'),
          publishNow: fd.get('publishNow') === 'on'
        }
      });
      e.target.reset();
      showToast('Policy created');
      await refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('publishVersionForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      const res = await api(`/api/policies/${encodeURIComponent(fd.get('policyId'))}/publish`, {
        method: 'POST',
        body: {
          bump: fd.get('bump'),
          changeSummary: fd.get('changeSummary'),
          contentMarkdown: fd.get('contentMarkdown')
        }
      });
      e.target.reset();
      showToast(`Published v${res.version.version}`);
      await refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('createCampaignForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const depts = String(fd.get('departments') || '').split(',').map((s) => s.trim()).filter(Boolean);
    try {
      const res = await api('/api/campaigns', {
        method: 'POST',
        body: {
          name: fd.get('name'),
          type: fd.get('type'),
          departments: depts.length > 0 ? depts : undefined
        }
      });
      e.target.reset();
      showToast(`Campaign launched (${res.assignmentsCount} assignments)`);
      await refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('addEmployeeForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await api('/api/employees', {
        method: 'POST',
        body: { email: fd.get('email'), fullName: fd.get('fullName'), department: fd.get('department') }
      });
      e.target.reset();
      showToast('Employee saved');
      await refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('issuePortalLinkForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      const res = await api('/api/portal-links', {
        method: 'POST',
        body: { employeeEmail: fd.get('employeeEmail'), pin: fd.get('pin') || undefined }
      });
      const out = document.getElementById('portalLinkOutput');
      out.textContent = `Portal URL: ${window.location.origin}${res.portalUrl}\nJTI: ${res.jti}\nPIN Required: ${res.pinRequired}`;
      out.classList.remove('hidden');
      showToast('Signed PFSP1 Staff Portal link generated');
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('createWaiverForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await api('/api/waivers', {
        method: 'POST',
        body: {
          policyId: fd.get('policyId'),
          requesterEmail: fd.get('requesterEmail'),
          riskLevel: fd.get('riskLevel'),
          durationDays: Number(fd.get('durationDays')),
          justification: fd.get('justification'),
          compensatingControls: String(fd.get('compensatingControls') || '').split(';').map((s) => s.trim()).filter(Boolean)
        }
      });
      e.target.reset();
      showToast('Exception waiver submitted');
      await refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('createAnnexForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await api('/api/annexes', {
        method: 'POST',
        body: { policyId: fd.get('policyId'), title: fd.get('title'), content: fd.get('content') }
      });
      e.target.reset();
      showToast('Confidential annex encrypted & vaulted');
      await refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('rotateVaultKeyBtn').addEventListener('click', async () => {
    try {
      const res = await api('/api/keys/vault/rotate', { method: 'POST', body: {} });
      showToast(`Vault key rotated -> ${res.activeVaultKid} (${res.rewrapped} re-wrapped)`);
      await refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('rotateEd25519Btn').addEventListener('click', async () => {
    try {
      const res = await api('/api/keys/signing/rotate', { method: 'POST', body: {} });
      showToast(`Ed25519 JWKS rotated -> ${res.activeSigningKid}`);
      await refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('createKeyForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      const res = await api('/api/keys', { method: 'POST', body: { name: fd.get('name'), role: fd.get('role') } });
      const out = document.getElementById('newKeyOutput');
      out.textContent = `NEW API KEY (copy once): ${res.apiKey}`;
      out.classList.remove('hidden');
      e.target.reset();
      await refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('createWebhookForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await api('/api/webhooks', { method: 'POST', body: { url: fd.get('url') } });
      e.target.reset();
      showToast('Webhook registered');
      await refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('verifyCertForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const out = document.getElementById('verifyCertResult');
    try {
      const res = await api('/api/public/verify-certificate', { method: 'POST', body: { certificate: fd.get('certificate') } });
      out.textContent = JSON.stringify(res, null, 2);
      out.classList.remove('hidden');
    } catch (err) {
      out.textContent = `INVALID: ${err.message}`;
      out.classList.remove('hidden');
    }
  });

  // Delegated table & export actions
  document.addEventListener('click', async (e) => {
    const expBtn = e.target.closest('button[data-export]');
    if (expBtn) {
      const path = `${expBtn.dataset.export}?apiKey=${encodeURIComponent(state.apiKey)}`;
      if (expBtn.dataset.open === '1') {
        window.open(path, '_blank', 'noopener');
      } else {
        window.location.href = path;
      }
      return;
    }

    const actBtn = e.target.closest('button[data-action]');
    if (!actBtn) return;
    const action = actBtn.dataset.action;
    const id = actBtn.dataset.id;

    try {
      if (action === 'diff-policy') {
        const res = await api(`/api/policies/${encodeURIComponent(id)}/diff`);
        document.getElementById('diffTitle').textContent = `Diff: ${res.title} (v${res.fromVersion} → v${res.toVersion})`;
        document.getElementById('diffViewer').innerHTML = res.diff.hunks.map((h) => {
          const cls = h.type === 'added' ? 'diff-added' : (h.type === 'removed' ? 'diff-removed' : 'diff-unchanged');
          const prefix = h.type === 'added' ? '+' : (h.type === 'removed' ? '-' : ' ');
          return `<div class="${cls}">${prefix} ${esc(h.line)}</div>`;
        }).join('');
        document.getElementById('diffCard').classList.remove('hidden');
      } else if (action === 'retire-policy') {
        await api(`/api/policies/${encodeURIComponent(id)}/retire`, { method: 'POST', body: {} });
        showToast('Policy retired');
        await refreshAll();
      } else if (action === 'close-campaign') {
        const res = await api(`/api/campaigns/${encodeURIComponent(id)}/close`, { method: 'POST', body: {} });
        showToast(`Campaign certified (PFCP1: ${res.certificate.fingerprint})`);
        await refreshAll();
      } else if (action === 'approve-waiver') {
        const approverEmail = window.prompt('Approver Email (cannot equal requester):', 'claire.dubois@acmecloud.io');
        if (!approverEmail) return;
        await api(`/api/waivers/${encodeURIComponent(id)}/decide`, { method: 'POST', body: { decision: 'APPROVE', approverEmail } });
        showToast('Waiver approval recorded');
        await refreshAll();
      } else if (action === 'reject-waiver') {
        const approverEmail = window.prompt('Reviewer Email:', 'claire.dubois@acmecloud.io');
        if (!approverEmail) return;
        await api(`/api/waivers/${encodeURIComponent(id)}/decide`, { method: 'POST', body: { decision: 'REJECT', approverEmail, reason: 'Risk rejected' } });
        showToast('Waiver rejected');
        await refreshAll();
      } else if (action === 'revoke-waiver') {
        await api(`/api/waivers/${encodeURIComponent(id)}/revoke`, { method: 'POST', body: { reason: 'Revoked via studio' } });
        showToast('Waiver revoked');
        await refreshAll();
      } else if (action === 'decrypt-annex') {
        const res = await api(`/api/annexes/${encodeURIComponent(id)}/decrypt`, { method: 'POST', body: {} });
        const box = document.getElementById('decryptedAnnexBox');
        box.textContent = `[${res.title} | key=${res.vaultKid}]\n\n${res.content}`;
        box.classList.remove('hidden');
        showToast('Annex decrypted (audit logged)');
      } else if (action === 'revoke-key') {
        await api(`/api/keys/${encodeURIComponent(id)}/revoke`, { method: 'POST', body: {} });
        showToast('API key revoked');
        await refreshAll();
      } else if (action === 'test-webhook') {
        const res = await api(`/api/webhooks/${encodeURIComponent(id)}/test`, { method: 'POST', body: {} });
        showToast(`Webhook test: ${res.delivery.ok ? 'DELIVERED' : res.delivery.error}`);
        await refreshAll();
      } else if (action === 'rotate-webhook') {
        await api(`/api/webhooks/${encodeURIComponent(id)}/rotate-secret`, { method: 'POST', body: {} });
        showToast('Webhook dual-secret rotated');
        await refreshAll();
      } else if (action === 'delete-webhook') {
        await api(`/api/webhooks/${encodeURIComponent(id)}`, { method: 'DELETE' });
        showToast('Webhook deleted');
        await refreshAll();
      }
    } catch (err) {
      showToast(err.message);
    }
  });

  // Boot
  refreshAll().then(connectSse).catch((err) => {
    document.getElementById('workspaceSubtitle').textContent = `Auth required: ${err.message}`;
  });
})();
