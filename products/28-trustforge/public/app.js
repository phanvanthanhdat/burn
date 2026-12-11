(function () {
  'use strict';

  const state = {
    apiKey: document.getElementById('apiKeyInput').value.trim(),
    workspaceId: 'ws_cloudpulse',
    workspaceSlug: 'cloudpulse',
    sse: null
  };

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function fmtMoney(cents) {
    return '$' + (Number(cents || 0) / 100).toLocaleString('en-US', { maximumFractionDigits: 0 });
  }

  function showToast(msg) {
    const el = document.getElementById('toast');
    el.textContent = msg;
    el.style.display = 'block';
    clearTimeout(el._timer);
    el._timer = setTimeout(() => { el.style.display = 'none'; }, 3500);
  }

  async function api(path, options = {}) {
    const sep = path.includes('?') ? '&' : '?';
    const fullPath = path.includes('workspaceId=') ? path : `${path}${sep}workspaceId=${encodeURIComponent(state.workspaceId)}`;
    const res = await fetch(fullPath, {
      ...options,
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${state.apiKey}`,
        ...(options.headers || {})
      }
    });
    const text = await res.text();
    let data = {};
    try { data = JSON.parse(text); } catch { data = { raw: text }; }
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return data;
  }

  function connectSse() {
    if (state.sse) {
      try { state.sse.close(); } catch {}
    }
    const url = `/api/stream?workspaceId=${encodeURIComponent(state.workspaceId)}&apiKey=${encodeURIComponent(state.apiKey)}`;
    const es = new EventSource(url);
    const feed = document.getElementById('liveEventFeed');
    const pushItem = (label, detail) => {
      const div = document.createElement('div');
      div.className = 'event-item';
      div.innerHTML = `<span class="badge badge-public">${esc(label)}</span> ${esc(detail)}`;
      feed.prepend(div);
      while (feed.children.length > 25) feed.lastChild.remove();
    };
    const events = [
      'access_request.submitted',
      'access_request.approved',
      'access_request.revoked',
      'document.downloaded',
      'document.uploaded',
      'questionnaire.created',
      'subprocessor_notice.published',
      'control.evidence_stale'
    ];
    events.forEach((ev) => {
      es.addEventListener(ev, (e) => {
        try {
          const parsed = JSON.parse(e.data);
          pushItem(ev, JSON.stringify(parsed.data || parsed));
        } catch {
          pushItem(ev, e.data);
        }
      });
    });
    state.sse = es;
  }

  async function loadWorkspaces() {
    const { workspaces } = await api('/api/workspaces');
    const select = document.getElementById('workspaceSelect');
    select.innerHTML = workspaces.map((w) => `<option value="${esc(w.id)}" data-slug="${esc(w.slug)}">${esc(w.name)}</option>`).join('');
    if (workspaces.length > 0 && !workspaces.some((w) => w.id === state.workspaceId)) {
      state.workspaceId = workspaces[0].id;
      state.workspaceSlug = workspaces[0].slug;
    } else {
      const current = workspaces.find((w) => w.id === state.workspaceId);
      if (current) state.workspaceSlug = current.slug;
    }
    select.value = state.workspaceId;
    document.getElementById('openPortalLink').href = `/portal?slug=${encodeURIComponent(state.workspaceSlug)}`;
    document.getElementById('widgetSnippetBox').textContent =
      `<script src="${window.location.origin}/widget/${state.workspaceSlug}.js" async></script>`;
  }

  async function loadOverview() {
    const data = await api('/api/overview');
    const ws = data.workspace;
    const a = data.analytics;
    document.getElementById('wsHeading').textContent = ws.name;
    document.getElementById('wsMeta').textContent =
      `Slug: ${ws.slug} | Ed25519 Key: ${data.activeSigningKid} | Vault Key: ${data.activeVaultKid} | Audit Chain: ${data.auditIntegrity.valid ? 'VERIFIED' : 'TAMPERED'}`;

    document.getElementById('overviewKpis').innerHTML = [
      { label: 'Security Posture Score', val: `${a.posture.postureScore}/100 (${a.posture.grade})`, sub: `${a.posture.passRatePct}% controls passing (${a.posture.staleCount} stale)` },
      { label: 'Influenced Enterprise ARR', val: fmtMoney(a.revenueImpact.totalInfluencedArrCents), sub: `${a.accessWorkflow.approvedRequests} active grants • ${a.accessWorkflow.pendingRequests} pending` },
      { label: 'NDA & Evidence Downloads', val: `${a.vault.totalDownloads}`, sub: `${a.vault.watermarkedDownloads} watermarked • ${a.accessWorkflow.ndaCompletionRatePct}% NDA signed` },
      { label: 'Questionnaire Auto-Fill', val: `${a.questionnaires.avgAutoFillCoveragePct}%`, sub: `${a.questionnaires.estimatedHoursSaved} hrs saved across ${a.questionnaires.totalProjects} projects` }
    ].map((k) => `<div class="card"><div class="kpi-label">${esc(k.label)}</div><div class="kpi-value">${esc(k.val)}</div><div class="kpi-sub">${esc(k.sub)}</div></div>`).join('');

    document.getElementById('overviewFrameworksBody').innerHTML = a.posture.frameworkBreakdown.map((f) => `
      <tr>
        <td><strong>${esc(f.code)}</strong><div style="font-size:11px;color:#94a3b8;">${esc(f.name)}</div></td>
        <td><span class="badge badge-${esc(f.status)}">${esc(f.status)}</span></td>
        <td>${f.passingControls}/${f.mappedControls}</td>
        <td>${f.readinessPct}%</td>
        <td>${esc(f.expiresAt ? String(f.expiresAt).slice(0, 10) : 'Continuous')}</td>
      </tr>
    `).join('');

    document.getElementById('topDocsBody').innerHTML = a.vault.topDocuments.map((d) => `
      <tr>
        <td><strong>${esc(d.title)}</strong></td>
        <td><span class="badge badge-${esc(d.accessLevel)}">${esc(d.accessLevel)}</span></td>
        <td>${d.downloadCount}</td>
      </tr>
    `).join('');

    // Populate NDA policy form
    document.getElementById('ndaVersionInput').value = ws.nda?.version || '1.0';
    document.getElementById('ndaTextInput').value = ws.nda?.text || '';
    document.getElementById('grantDaysInput').value = ws.accessPolicy?.defaultGrantDays || 14;
    document.getElementById('allowDomainsInput').value = (ws.accessPolicy?.autoApproveDomains || []).join(', ');
    document.getElementById('blockDomainsInput').value = (ws.accessPolicy?.blockedDomains || []).join(', ');
  }

  async function loadCompliance() {
    const [{ frameworks }, { controls }] = await Promise.all([api('/api/frameworks'), api('/api/controls')]);
    document.getElementById('frameworksTableBody').innerHTML = frameworks.map((f) => `
      <tr>
        <td><strong>${esc(f.code)}</strong></td>
        <td>${esc(f.name)}</td>
        <td><span class="badge badge-${esc(f.status)}">${esc(f.status)}</span></td>
        <td>${esc(f.auditor || '—')}</td>
        <td>${esc(f.expiresAt ? String(f.expiresAt).slice(0, 10) : '—')}</td>
        <td><button class="btn btn-sm btn-secondary" data-certify-fw="${esc(f.id)}">Mark Certified</button></td>
      </tr>
    `).join('');

    document.getElementById('controlsTableBody').innerHTML = controls.map((c) => `
      <tr>
        <td class="mono">${esc(c.code)}</td>
        <td><strong>${esc(c.title)}</strong><div style="font-size:11px;color:#94a3b8;">${esc(c.description)}</div></td>
        <td>${esc(c.category)}</td>
        <td class="mono">${esc((c.frameworkCodes || []).join(', '))}</td>
        <td><span class="badge badge-${esc(c.status)}">${esc(c.status)}</span></td>
        <td><span class="badge badge-${esc(c.freshness)}">${esc(c.freshness)}</span></td>
        <td><button class="btn btn-sm btn-secondary" data-refresh-ctl="${esc(c.id)}">Verify Today</button></td>
      </tr>
    `).join('');
  }

  async function loadVault() {
    const { documents } = await api('/api/documents');
    document.getElementById('documentsTableBody').innerHTML = documents.map((d) => `
      <tr>
        <td><strong>${esc(d.title)}</strong><div class="mono" style="color:#94a3b8;">v${d.version} • ${d.byteSize} bytes</div></td>
        <td>${esc(d.category)}</td>
        <td><span class="badge badge-${esc(d.accessLevel)}">${esc(d.accessLevel)}</span></td>
        <td class="mono">${esc(d.encryption?.alg)} (${esc(d.encryption?.kid)})</td>
        <td>${d.downloadCount}</td>
        <td><button class="btn btn-sm btn-secondary" data-dl-doc="${esc(d.id)}">Preview Download</button></td>
      </tr>
    `).join('');
  }

  async function loadAccess() {
    const [{ accessRequests }, { downloads }] = await Promise.all([api('/api/access-requests'), api('/api/downloads')]);
    document.getElementById('accessRequestsTableBody').innerHTML = accessRequests.map((r) => `
      <tr>
        <td><strong>${esc(r.buyerName)}</strong><div class="mono" style="color:#94a3b8;">${esc(r.buyerEmail)}</div></td>
        <td>${esc(r.buyerCompany)}</td>
        <td><span class="badge badge-${esc(r.status)}">${esc(r.status)}</span><div style="font-size:11px;color:#94a3b8;">${esc(r.policyReason)}</div></td>
        <td class="mono">${r.ndaReceipt ? `TFN1 (${esc(r.ndaReceipt.kid)})` : '—'}</td>
        <td>${fmtMoney(r.dealValueCents)}</td>
        <td style="display:flex;gap:6px;flex-wrap:wrap;">
          ${r.status === 'pending' ? `<button class="btn btn-sm btn-success" data-approve-req="${esc(r.id)}">Approve</button>` : ''}
          ${r.status === 'pending' ? `<button class="btn btn-sm btn-danger" data-deny-req="${esc(r.id)}">Deny</button>` : ''}
          ${r.status === 'approved' ? `<button class="btn btn-sm btn-danger" data-revoke-req="${esc(r.id)}">Revoke JTI</button>` : ''}
          ${r.ndaReceipt ? `<button class="btn btn-sm btn-secondary" data-copy-nda="${esc(r.ndaReceipt.receipt)}">Load Receipt</button>` : ''}
        </td>
      </tr>
    `).join('');

    document.getElementById('downloadsTableBody').innerHTML = downloads.slice(0, 15).map((d) => `
      <tr>
        <td>${esc(d.documentTitle)}</td>
        <td>${esc(d.buyerCompany || d.buyerName)}</td>
        <td class="mono">${esc(d.watermarkId || 'public')}</td>
        <td class="mono">${esc(String(d.downloadedAt || '').slice(0, 19))}</td>
      </tr>
    `).join('');
  }

  async function loadQuestionnaires() {
    const [{ questionnaires }, { entries }] = await Promise.all([api('/api/questionnaires'), api('/api/answer-bank')]);
    document.getElementById('answerBankCount').textContent = String(entries.length);
    document.getElementById('questionnairesTableBody').innerHTML = questionnaires.map((q) => `
      <tr>
        <td><strong>${esc(q.title)}</strong><div style="font-size:11px;color:#94a3b8;">${esc(q.framework)} • ${q.stats.total} questions</div></td>
        <td>${esc(q.buyerCompany)}</td>
        <td>${q.stats.coveragePct}% (${q.stats.highConfidence} high)</td>
        <td>${(q.stats.estimatedMinutesSaved / 60).toFixed(1)} hrs</td>
        <td><span class="badge badge-${esc(q.status)}">${esc(q.status)}</span></td>
        <td style="display:flex;gap:6px;flex-wrap:wrap;">
          <button class="btn btn-sm btn-secondary" data-autofill-q="${esc(q.id)}">Re-Run BM25</button>
          <button class="btn btn-sm btn-success" data-approve-q="${esc(q.id)}">Approve All</button>
          <button class="btn btn-sm btn-secondary" data-export-q="${esc(q.id)}">CSV</button>
        </td>
      </tr>
    `).join('');

    document.getElementById('answerBankTableBody').innerHTML = entries.map((e) => `
      <tr>
        <td><span class="badge badge-public">${esc(e.category)}</span></td>
        <td><strong>${esc(e.question)}</strong><div style="font-size:12px;color:#94a3b8;margin-top:4px;">${esc(e.answer)}</div></td>
        <td>${esc(e.shortAnswer)}</td>
        <td class="mono">${esc((e.linkedControlCodes || []).join(', '))}</td>
        <td>${e.usageCount || 0}</td>
      </tr>
    `).join('');
  }

  async function loadSubprocessors() {
    const [{ subprocessors }, { notices }, { subscribers }] = await Promise.all([
      api('/api/subprocessors'),
      api('/api/subprocessor-notices'),
      api('/api/subscribers')
    ]);
    document.getElementById('subprocessorsTableBody').innerHTML = subprocessors.map((s) => `
      <tr>
        <td><strong>${esc(s.name)}</strong></td>
        <td>${esc(s.purpose)}</td>
        <td>${esc((s.regions || []).join(', '))}</td>
        <td>${esc(s.transferMechanism)}</td>
        <td><span class="badge badge-${esc(s.status)}">${esc(s.status)}</span></td>
      </tr>
    `).join('');

    document.getElementById('noticesTableBody').innerHTML = notices.map((n) => `
      <tr>
        <td><strong>${esc(n.title)}</strong><div style="font-size:11px;color:#94a3b8;">${esc(n.summary)}</div></td>
        <td class="mono">${esc(n.effectiveDate)}</td>
        <td>${n.notifiedCount} subscribers</td>
      </tr>
    `).join('') || '<tr><td colspan="3">No change notices published yet.</td></tr>';

    document.getElementById('subscribersTableBody').innerHTML = subscribers.map((s) => `
      <tr>
        <td class="mono">${esc(s.email)}</td>
        <td>${esc(s.company || '—')}</td>
        <td><span class="badge badge-${esc(s.status)}">${esc(s.status)}</span></td>
      </tr>
    `).join('');
  }

  async function loadIntegrations() {
    const [{ apiKeys }, { webhooks }, audit] = await Promise.all([
      api('/api/api-keys'),
      api('/api/webhooks'),
      api('/api/audit')
    ]);
    document.getElementById('apiKeysTableBody').innerHTML = apiKeys.map((k) => `
      <tr>
        <td>${esc(k.name)}</td>
        <td><span class="badge badge-public">${esc(k.role)}</span></td>
        <td class="mono">${esc(k.prefix)}...</td>
        <td><span class="badge badge-${esc(k.status)}">${esc(k.status)}</span></td>
        <td>${k.status === 'active' ? `<button class="btn btn-sm btn-danger" data-revoke-key="${esc(k.id)}">Revoke</button>` : '—'}</td>
      </tr>
    `).join('');

    document.getElementById('webhooksTableBody').innerHTML = webhooks.map((w) => `
      <tr>
        <td class="mono">${esc(w.url)}</td>
        <td>${esc(w.format)}</td>
        <td class="mono">${esc(w.secretPreview)}</td>
        <td><button class="btn btn-sm btn-secondary" data-rotate-wh="${esc(w.id)}">Rotate Secret</button></td>
      </tr>
    `).join('') || '<tr><td colspan="4">No webhooks configured.</td></tr>';

    document.getElementById('auditStatusBanner').innerHTML =
      `<span class="badge ${audit.verification.valid ? 'badge-certified' : 'badge-expired'}">${audit.verification.valid ? 'SHA-256 CHAIN VERIFIED' : 'CHAIN TAMPERED'}</span> ` +
      `<span class="mono">Entries Checked: ${audit.verification.checked} | Head: ${esc(String(audit.verification.headHash || '').slice(0, 20))}...</span>`;

    document.getElementById('auditTableBody').innerHTML = audit.entries.slice(0, 30).map((e) => `
      <tr>
        <td class="mono">#${e.seq}</td>
        <td>${esc(e.actor)}</td>
        <td class="mono">${esc(e.action)}</td>
        <td>${esc(e.resourceType)}:${esc(e.resourceId || '')}</td>
        <td class="mono">${esc(String(e.hash).slice(0, 16))}...</td>
      </tr>
    `).join('');
  }

  async function refreshAll() {
    try {
      await loadWorkspaces();
      await Promise.all([
        loadOverview(),
        loadCompliance(),
        loadVault(),
        loadAccess(),
        loadQuestionnaires(),
        loadSubprocessors(),
        loadIntegrations()
      ]);
      connectSse();
    } catch (err) {
      showToast(`Error: ${err.message}`);
    }
  }

  // Navigation
  document.querySelectorAll('.nav-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));
      document.querySelectorAll('.view').forEach((v) => v.classList.remove('active'));
      btn.classList.add('active');
      document.getElementById(`view-${btn.dataset.view}`).classList.add('active');
    });
  });

  document.getElementById('connectBtn').addEventListener('click', () => {
    state.apiKey = document.getElementById('apiKeyInput').value.trim();
    refreshAll();
    showToast('Connected with updated API key');
  });
  document.getElementById('refreshBtn').addEventListener('click', refreshAll);
  document.getElementById('workspaceSelect').addEventListener('change', (e) => {
    state.workspaceId = e.target.value;
    refreshAll();
  });

  // Action buttons
  document.getElementById('runSweepBtn').addEventListener('click', async () => {
    const { sweep } = await api('/api/compliance/sweep', { method: 'POST', body: '{}' });
    showToast(`Sweep complete: ${sweep.alertsTriggered.length} alerts triggered (${sweep.staleControlsCount} stale controls)`);
    refreshAll();
  });

  document.getElementById('verifyAuditQuickBtn').addEventListener('click', async () => {
    const v = await api('/api/audit/verify');
    showToast(v.valid ? `Audit chain VERIFIED (${v.checked} entries)` : `Audit chain FAILED at #${v.brokenAtSeq}`);
  });

  document.getElementById('frameworkForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    await api('/api/frameworks', { method: 'POST', body: JSON.stringify(Object.fromEntries(fd.entries())) });
    e.target.reset();
    showToast('Framework added');
    refreshAll();
  });

  document.getElementById('controlForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const body = Object.fromEntries(fd.entries());
    body.frameworkCodes = String(body.frameworkCodes || '').split(',').map((s) => s.trim()).filter(Boolean);
    await api('/api/controls', { method: 'POST', body: JSON.stringify(body) });
    e.target.reset();
    showToast('Security control added');
    refreshAll();
  });

  document.getElementById('documentForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const body = Object.fromEntries(fd.entries());
    body.frameworkCodes = String(body.frameworkCodes || '').split(',').map((s) => s.trim()).filter(Boolean);
    await api('/api/documents', { method: 'POST', body: JSON.stringify(body) });
    e.target.reset();
    showToast('Encrypted document stored in AES-256-GCM vault');
    refreshAll();
  });

  document.getElementById('rotateVaultKeyBtn').addEventListener('click', async () => {
    const { rotation } = await api('/api/vault/rotate-key', { method: 'POST', body: '{}' });
    showToast(`Vault rotated to ${rotation.newKid} (${rotation.reEncryptedCount} docs re-encrypted)`);
    refreshAll();
  });

  document.getElementById('rotateEdKeyBtn').addEventListener('click', async () => {
    const res = await api('/api/keys/signing/rotate', { method: 'POST', body: '{}' });
    showToast(`Ed25519 rotated to ${res.newKey.kid}`);
    refreshAll();
  });

  document.getElementById('ndaPolicyForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    await api(`/api/workspaces/${encodeURIComponent(state.workspaceId)}`, {
      method: 'PATCH',
      body: JSON.stringify({
        nda: {
          version: document.getElementById('ndaVersionInput').value.trim(),
          text: document.getElementById('ndaTextInput').value
        },
        accessPolicy: {
          defaultGrantDays: Number(document.getElementById('grantDaysInput').value) || 14,
          autoApproveDomains: document.getElementById('allowDomainsInput').value.split(',').map((s) => s.trim()).filter(Boolean),
          blockedDomains: document.getElementById('blockDomainsInput').value.split(',').map((s) => s.trim()).filter(Boolean)
        }
      })
    });
    showToast('NDA & domain policy updated');
    refreshAll();
  });

  document.getElementById('ndaVerifyBtn').addEventListener('click', async () => {
    const receipt = document.getElementById('ndaVerifyInput').value.trim();
    const result = await api('/api/nda/verify', { method: 'POST', body: JSON.stringify({ receipt }) });
    document.getElementById('ndaVerifyOutput').textContent = JSON.stringify(result, null, 2);
  });

  document.getElementById('answerBankForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const body = Object.fromEntries(fd.entries());
    body.tags = String(body.tags || '').split(',').map((s) => s.trim()).filter(Boolean);
    body.linkedControlCodes = String(body.linkedControlCodes || '').split(',').map((s) => s.trim()).filter(Boolean);
    await api('/api/answer-bank', { method: 'POST', body: JSON.stringify(body) });
    e.target.reset();
    showToast('Answer added to curated bank');
    refreshAll();
  });

  document.getElementById('questionnaireForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const body = Object.fromEntries(fd.entries());
    const { questionnaire } = await api('/api/questionnaires', { method: 'POST', body: JSON.stringify(body) });
    e.target.reset();
    showToast(`Questionnaire auto-filled: ${questionnaire.stats.coveragePct}% coverage`);
    refreshAll();
  });

  document.getElementById('bankSearchBtn').addEventListener('click', async () => {
    const query = document.getElementById('bankSearchInput').value.trim();
    const res = await api('/api/answer-bank/search', { method: 'POST', body: JSON.stringify({ query, limit: 3 }) });
    document.getElementById('bankSearchResult').textContent = res.matches
      .map((m) => `[${Math.round(m.confidence * 100)}% ${m.tier}] ${m.entry.question}`)
      .join(' | ') || 'No matches above threshold.';
  });

  document.getElementById('subprocessorForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const body = Object.fromEntries(fd.entries());
    body.regions = String(body.regions || '').split(',').map((s) => s.trim()).filter(Boolean);
    await api('/api/subprocessors', { method: 'POST', body: JSON.stringify(body) });
    e.target.reset();
    showToast('Subprocessor added');
    refreshAll();
  });

  document.getElementById('noticeForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const res = await api('/api/subprocessor-notices', { method: 'POST', body: JSON.stringify(Object.fromEntries(fd.entries())) });
    e.target.reset();
    showToast(`Published notice to ${res.notifiedSubscribers} active subscribers`);
    refreshAll();
  });

  document.getElementById('apiKeyForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const { apiKey } = await api('/api/api-keys', { method: 'POST', body: JSON.stringify(Object.fromEntries(fd.entries())) });
    document.getElementById('newKeyOutput').textContent = `NEW RAW KEY (copy now): ${apiKey.rawKey}`;
    e.target.reset();
    refreshAll();
  });

  document.getElementById('webhookForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    await api('/api/webhooks', { method: 'POST', body: JSON.stringify(Object.fromEntries(fd.entries())) });
    e.target.reset();
    showToast('Webhook registered');
    refreshAll();
  });

  document.getElementById('downloadForensicBtn').addEventListener('click', () => {
    window.open(`/api/exports/forensic?workspaceId=${encodeURIComponent(state.workspaceId)}&apiKey=${encodeURIComponent(state.apiKey)}`, '_blank');
  });

  // Delegated click handlers
  document.addEventListener('click', async (e) => {
    const t = e.target;
    try {
      if (t.dataset.certifyFw) {
        await api(`/api/frameworks/${encodeURIComponent(t.dataset.certifyFw)}`, { method: 'PATCH', body: JSON.stringify({ status: 'certified' }) });
        showToast('Framework marked certified');
        refreshAll();
      } else if (t.dataset.refreshCtl) {
        await api(`/api/controls/${encodeURIComponent(t.dataset.refreshCtl)}`, {
          method: 'PATCH',
          body: JSON.stringify({ status: 'passing', lastTestedAt: new Date().toISOString() })
        });
        showToast('Control verified today');
        refreshAll();
      } else if (t.dataset.dlDoc) {
        window.open(`/api/documents/${encodeURIComponent(t.dataset.dlDoc)}/download?workspaceId=${encodeURIComponent(state.workspaceId)}&apiKey=${encodeURIComponent(state.apiKey)}`, '_blank');
      } else if (t.dataset.approveReq) {
        const res = await api(`/api/access-requests/${encodeURIComponent(t.dataset.approveReq)}/approve`, { method: 'POST', body: '{}' });
        showToast(`Approved! Portal link token generated (${res.portalToken.slice(0, 16)}...)`);
        refreshAll();
      } else if (t.dataset.denyReq) {
        await api(`/api/access-requests/${encodeURIComponent(t.dataset.denyReq)}/deny`, { method: 'POST', body: JSON.stringify({ reason: 'Denied via Studio' }) });
        showToast('Access request denied');
        refreshAll();
      } else if (t.dataset.revokeReq) {
        await api(`/api/access-requests/${encodeURIComponent(t.dataset.revokeReq)}/revoke`, { method: 'POST', body: JSON.stringify({ reason: 'Revoked via Studio' }) });
        showToast('Buyer JTI revoked immediately');
        refreshAll();
      } else if (t.dataset.copyNda) {
        document.getElementById('ndaVerifyInput').value = t.dataset.copyNda;
        showToast('Receipt loaded into Ed25519 verifier');
      } else if (t.dataset.autofillQ) {
        await api(`/api/questionnaires/${encodeURIComponent(t.dataset.autofillQ)}/autofill`, { method: 'POST', body: '{}' });
        showToast('BM25 auto-fill updated');
        refreshAll();
      } else if (t.dataset.approveQ) {
        await api(`/api/questionnaires/${encodeURIComponent(t.dataset.approveQ)}/approve-all`, { method: 'POST', body: '{}' });
        showToast('All matched answers approved');
        refreshAll();
      } else if (t.dataset.exportQ) {
        window.open(`/api/questionnaires/${encodeURIComponent(t.dataset.exportQ)}/export?format=csv&workspaceId=${encodeURIComponent(state.workspaceId)}&apiKey=${encodeURIComponent(state.apiKey)}`, '_blank');
      } else if (t.dataset.revokeKey) {
        await api(`/api/api-keys/${encodeURIComponent(t.dataset.revokeKey)}/revoke`, { method: 'POST', body: '{}' });
        showToast('API key revoked');
        refreshAll();
      } else if (t.dataset.rotateWh) {
        await api(`/api/webhooks/${encodeURIComponent(t.dataset.rotateWh)}/rotate`, { method: 'POST', body: '{}' });
        showToast('Webhook secret rotated (24h dual-secret grace active)');
        refreshAll();
      } else if (t.dataset.exportPack) {
        window.open(`/api/exports/security-pack?mode=${encodeURIComponent(t.dataset.exportPack)}&workspaceId=${encodeURIComponent(state.workspaceId)}&apiKey=${encodeURIComponent(state.apiKey)}`, '_blank');
      } else if (t.dataset.exportCsv) {
        window.open(`/api/exports/csv?type=${encodeURIComponent(t.dataset.exportCsv)}&workspaceId=${encodeURIComponent(state.workspaceId)}&apiKey=${encodeURIComponent(state.apiKey)}`, '_blank');
      }
    } catch (err) {
      showToast(`Action error: ${err.message}`);
    }
  });

  refreshAll();
})();
