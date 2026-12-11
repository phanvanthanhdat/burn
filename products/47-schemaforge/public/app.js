'use strict';

(() => {
  const state = {
    apiKey: localStorage.getItem('schemaforge_api_key') || 'sf_adm_demo_admin_key_2026_schemaforge',
    actorEmail: localStorage.getItem('schemaforge_actor_email') || 'architect@acme.example',
    sse: null,
    consumers: [],
    deprecations: [],
    certificates: []
  };

  const VIEW_TITLES = {
    overview: 'Overview & API Governance Posture',
    registry: 'API Contract Registry & AST Breaking-Change Studio',
    waivers: 'Dual-Control Breaking-Change Waivers (SoD)',
    sunsets: 'RFC 8594 Sunset Radar & Consumer Blast-Radius Matrix',
    portals: 'Zero-Leakage Partner Migration Portals & Trust Widget',
    vault: 'AES-256-GCM Spec Vault & Ed25519 Certificates',
    ops: 'Exports, Signed Webhooks & Audit Hash Chain'
  };

  function $(id) {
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

  function showToast(message, isError = false) {
    const el = $('toast');
    el.textContent = message;
    el.className = isError ? 'toast show err' : 'toast show';
    clearTimeout(el._timer);
    el._timer = setTimeout(() => { el.className = 'toast'; }, 4000);
  }

  async function apiFetch(url, options = {}) {
    const headers = {
      'x-api-key': state.apiKey,
      'x-actor-email': state.actorEmail,
      ...(options.headers || {})
    };
    if (options.body && typeof options.body === 'object') {
      headers['Content-Type'] = 'application/json';
      options.body = JSON.stringify(options.body);
    }
    const res = await fetch(url, { ...options, headers });
    const ct = res.headers.get('content-type') || '';
    const data = ct.includes('application/json') ? await res.json() : await res.text();
    if (!res.ok) {
      const msg = (data && data.error) ? `${data.code || res.status}: ${data.error}` : `HTTP ${res.status}`;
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
    $('view-title').textContent = VIEW_TITLES[viewName] || 'SchemaForge';
  }

  function connectSse() {
    if (state.sse) {
      state.sse.close();
      state.sse = null;
    }
    const pill = $('sse-pill');
    const es = new EventSource(`/api/events?apiKey=${encodeURIComponent(state.apiKey)}`);
    es.addEventListener('connected', () => {
      pill.textContent = 'SSE: Live';
      pill.classList.add('live');
    });
    es.onerror = () => {
      pill.textContent = 'SSE: Reconnecting';
      pill.classList.remove('live');
    };
    ['api.registered', 'contract.published', 'contract.diffed', 'waiver.requested', 'waiver.decided', 'deprecation.scheduled', 'migration.updated', 'radar.swept'].forEach((ev) => {
      es.addEventListener(ev, () => { refreshAll().catch(() => {}); });
    });
    state.sse = es;
  }

  async function refreshAll() {
    const [overview, apisRes, waiversRes, depsRes, consumersRes, portalsRes, vaultRes, certsRes, whRes, auditRes] = await Promise.all([
      apiFetch('/api/overview'),
      apiFetch('/api/apis'),
      apiFetch('/api/waivers'),
      apiFetch('/api/deprecations'),
      apiFetch('/api/consumers'),
      apiFetch('/api/portals'),
      apiFetch('/api/vault/documents'),
      apiFetch('/api/certificates'),
      apiFetch('/api/webhooks'),
      apiFetch('/api/audit?limit=40')
    ]);

    state.consumers = consumersRes.consumers || [];
    state.deprecations = depsRes.deprecations || [];
    state.certificates = certsRes.certificates || [];

    // Overview KPIs
    const p = overview.posture;
    $('workspace-subtitle').textContent = `${p.workspaceName} | Audit Chain: ${overview.auditIntegrity.valid ? 'VERIFIED' : 'TAMPERED'} (${overview.auditIntegrity.length} entries)`;
    $('overview-kpis').innerHTML = [
      { label: 'Posture Score', val: `${p.postureScore}/100 (${p.postureGrade})`, hint: `Avg Lint ${p.avgLintScore}/100` },
      { label: 'Registered APIs', val: `${p.totalApis}`, hint: `${p.totalVersions} published versions` },
      { label: 'Active Sunsets', val: `${p.activeDeprecations}`, hint: `${p.imminentSunsets} imminent / ${p.overdueSunsets} overdue` },
      { label: 'ARR At Risk', val: `$${Number(p.totalArrAtRiskUsd || 0).toLocaleString('en-US')}`, hint: `${p.unmigratedConsumerCount} unmigrated consumer(s)` },
      { label: 'Pending Waivers', val: `${p.pendingWaivers}`, hint: 'Dual-Control SoD queue' }
    ].map((k) => `<div class="card kpi"><div class="label">${esc(k.label)}</div><div class="value">${esc(k.val)}</div><div class="hint">${esc(k.hint)}</div></div>`).join('');

    $('overview-diffs-body').innerHTML = (overview.recentDiffs || []).map((d) => `
      <tr>
        <td><code>${esc(d.apiSlug)}</code></td>
        <td>${esc(d.baseVersion || '-')} -> ${esc(d.targetVersion || 'cand')}</td>
        <td><span class="badge ${d.breakingCount > 0 ? 'badge-danger' : 'badge-ok'}">${esc(d.breakingCount)}</span></td>
        <td>${esc(d.riskGrade)}</td>
        <td>$${esc(Number((d.blastRadius && d.blastRadius.totalArrAtRiskUsd) || 0).toLocaleString('en-US'))}</td>
      </tr>
    `).join('') || '<tr><td colspan="5" class="muted">No diffs recorded yet.</td></tr>';

    // APIs Table
    $('apis-table-body').innerHTML = (apisRes.apis || []).map((a) => `
      <tr>
        <td><strong>${esc(a.slug)}</strong><div class="muted">${esc(a.name)}</div></td>
        <td>${esc(a.ownerTeam)}</td>
        <td><span class="badge badge-info">${esc(a.tier)}</span></td>
        <td><code>${esc(a.activeVersion || 'none')}</code></td>
        <td>${esc(a.latestLintScore ?? 'N/A')}/100</td>
        <td>${esc(a.consumerCount)}</td>
      </tr>
    `).join('') || '<tr><td colspan="6" class="muted">No APIs registered.</td></tr>';

    // Waivers Table
    $('waivers-table-body').innerHTML = (waiversRes.waivers || []).map((w) => `
      <tr>
        <td><code>${esc(w.id)}</code></td>
        <td><strong>${esc(w.apiSlug)}</strong> @ ${esc(w.targetVersion)}</td>
        <td><span class="badge badge-danger">${esc(w.breakingCount)}</span></td>
        <td>$${esc(Number(w.arrAtRiskUsd || 0).toLocaleString('en-US'))}</td>
        <td>${esc(w.requestedBy)}</td>
        <td><span class="badge ${w.status === 'APPROVED' ? 'badge-ok' : w.status === 'REJECTED' ? 'badge-danger' : 'badge-warn'}">${esc(w.status)}</span></td>
        <td>
          ${w.status === 'PENDING'
            ? `<button class="btn btn-sm" data-waiver-approve="${esc(w.id)}">Approve (SFDW1)</button> <button class="btn btn-sm btn-danger" data-waiver-reject="${esc(w.id)}">Reject</button>`
            : `<span class="muted">${esc(w.certId || w.decidedBy || '')}</span>`}
        </td>
      </tr>
    `).join('') || '<tr><td colspan="7" class="muted">No waivers submitted.</td></tr>';

    // Sunsets Table
    $('sunsets-table-body').innerHTML = state.deprecations.map((d) => {
      const done = d.consumerMigrations.filter((m) => m.status === 'VERIFIED_MIGRATED' || m.status === 'WAIVED').length;
      return `
        <tr>
          <td><code>${esc(d.apiSlug)}</code></td>
          <td><code>${esc(d.endpoint)}</code></td>
          <td>${esc(d.sunsetDate)}</td>
          <td><span class="badge ${d.status === 'DECOMMISSIONED' ? 'badge-ok' : 'badge-warn'}">${esc(d.status)}</span></td>
          <td>${esc(done)} / ${esc(d.consumerMigrations.length)}</td>
          <td>
            <button class="btn btn-sm btn-secondary" data-dep-headers="${esc(d.id)}">RFC 8594 Headers</button>
            ${d.status === 'ACTIVE' ? `<button class="btn btn-sm" data-dep-decomm="${esc(d.id)}">Decommission</button>` : ''}
          </td>
        </tr>
      `;
    }).join('') || '<tr><td colspan="6" class="muted">No deprecations scheduled.</td></tr>';

    // Consumers Table & Portal select
    $('consumers-table-body').innerHTML = state.consumers.map((c) => `
      <tr>
        <td><strong>${esc(c.name)}</strong><div class="muted">${esc(c.ownerEmail)}</div></td>
        <td><code>${esc(c.apiSlug)}</code></td>
        <td><span class="badge badge-info">${esc(c.tier)}</span></td>
        <td>$${esc(Number(c.arrUsd || 0).toLocaleString('en-US'))}</td>
        <td><code>${esc((c.endpoints || []).join(', '))}</code></td>
      </tr>
    `).join('') || '<tr><td colspan="5" class="muted">No consumers registered.</td></tr>';

    $('prt-consumer-id').innerHTML = state.consumers.map((c) =>
      `<option value="${esc(c.id)}">${esc(c.name)} (${esc(c.apiSlug)})</option>`
    ).join('');

    // Portals Table & Widget Snippet
    $('portals-table-body').innerHTML = (portalsRes.portals || []).map((pr) => `
      <tr>
        <td><code>${esc(pr.id)}</code></td>
        <td>${esc(pr.consumerName)}</td>
        <td><code>${esc(pr.apiSlug)}</code></td>
        <td>${esc(pr.expiresAt.slice(0, 10))}</td>
        <td><span class="badge ${pr.revoked ? 'badge-danger' : 'badge-ok'}">${pr.revoked ? 'REVOKED' : 'ACTIVE'}</span></td>
        <td>
          ${!pr.revoked
            ? `<a class="btn btn-sm btn-secondary" href="${esc(pr.portalUrl)}" target="_blank" rel="noopener">Open</a> <button class="btn btn-sm btn-danger" data-portal-revoke="${esc(pr.id)}">Revoke</button>`
            : '<span class="muted">Revoked</span>'}
        </td>
      </tr>
    `).join('') || '<tr><td colspan="6" class="muted">No partner portals issued.</td></tr>';

    $('widget-snippet-code').textContent = `<script src="${window.location.origin}/widget.js" data-schemaforge-host="${window.location.origin}"></script>`;

    // Vault Table
    $('vault-table-body').innerHTML = (vaultRes.documents || []).map((v) => `
      <tr>
        <td><strong>${esc(v.title)}</strong><div class="muted">${esc(v.apiSlug)} | ${esc(v.docType)}</div></td>
        <td><code>${esc(v.keyId)}</code></td>
        <td><button class="btn btn-sm btn-secondary" data-vault-reveal="${esc(v.id)}">Decrypt</button></td>
      </tr>
    `).join('') || '<tr><td colspan="3" class="muted">Vault empty.</td></tr>';

    // Certificates Table
    $('certs-table-body').innerHTML = state.certificates.slice(0, 12).map((c) => `
      <tr>
        <td><code>${esc(c.certId)}</code></td>
        <td><span class="badge badge-info">${esc(c.certType)}</span></td>
        <td>${esc(c.resourceId)}</td>
        <td><button class="btn btn-sm btn-secondary" data-cert-verify="${esc(c.certId)}">Verify</button></td>
      </tr>
    `).join('') || '<tr><td colspan="4" class="muted">No certificates issued yet.</td></tr>';

    // Webhooks Table
    $('webhooks-table-body').innerHTML = (whRes.webhooks || []).map((w) => `
      <tr>
        <td>${esc(w.name)}</td>
        <td><code>${esc(w.url)}</code></td>
        <td>
          <button class="btn btn-sm btn-secondary" data-wh-rotate="${esc(w.id)}">Rotate</button>
          <button class="btn btn-sm" data-wh-test="${esc(w.id)}">Test</button>
        </td>
      </tr>
    `).join('') || '<tr><td colspan="3" class="muted">No webhooks registered.</td></tr>';

    // Audit Table
    $('audit-table-body').innerHTML = (auditRes.entries || []).map((a) => `
      <tr>
        <td>#${esc(a.seq)}</td>
        <td><code>${esc(a.action)}</code></td>
        <td>${esc(a.actor)}</td>
        <td>${esc(a.resourceType)}:${esc(a.resourceId || '')}</td>
        <td><code>${esc(String(a.hash || '').slice(0, 14))}</code></td>
      </tr>
    `).join('') || '<tr><td colspan="5" class="muted">No audit entries.</td></tr>';
  }

  function bindEvents() {
    $('api-key-input').value = state.apiKey;
    $('actor-email-input').value = state.actorEmail;

    $('nav-list').addEventListener('click', (e) => {
      const btn = e.target.closest('.nav-btn');
      if (btn) switchView(btn.dataset.view);
    });

    $('btn-connect').addEventListener('click', async () => {
      state.apiKey = $('api-key-input').value.trim();
      state.actorEmail = $('actor-email-input').value.trim() || 'architect@acme.example';
      localStorage.setItem('schemaforge_api_key', state.apiKey);
      localStorage.setItem('schemaforge_actor_email', state.actorEmail);
      try {
        await refreshAll();
        connectSse();
        showToast('Connected to SchemaForge workspace');
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $('btn-run-sweep').addEventListener('click', async () => {
      try {
        const res = await apiFetch('/api/radar/sweep', { method: 'POST', body: { force: true } });
        $('overview-action-output').textContent = JSON.stringify(res, null, 2);
        await refreshAll();
        showToast(`Radar sweep completed (${res.alertsEmitted} alerts)`);
      } catch (err) { showToast(err.message, true); }
    });

    $('btn-issue-posture').addEventListener('click', async () => {
      try {
        const res = await apiFetch('/api/certificates/posture', { method: 'POST', body: {} });
        $('overview-action-output').textContent = JSON.stringify(res.certificate, null, 2);
        await refreshAll();
        showToast(`Issued SFPS1 certificate ${res.certificate.certId}`);
      } catch (err) { showToast(err.message, true); }
    });

    $('btn-verify-audit-quick').addEventListener('click', async () => {
      try {
        const res = await apiFetch('/api/audit/verify');
        $('overview-action-output').textContent = JSON.stringify(res, null, 2);
        showToast(res.valid ? 'Audit chain verified intact' : 'Audit chain TAMPERED', !res.valid);
      } catch (err) { showToast(err.message, true); }
    });

    $('btn-register-api').addEventListener('click', async () => {
      try {
        const res = await apiFetch('/api/apis', {
          method: 'POST',
          body: {
            slug: $('reg-slug').value.trim(),
            name: $('reg-name').value.trim(),
            ownerTeam: $('reg-team').value.trim(),
            tier: $('reg-tier').value
          }
        });
        await refreshAll();
        showToast(`Registered API ${res.api.slug}`);
      } catch (err) { showToast(err.message, true); }
    });

    function parseCandidateSpec() {
      const raw = $('diff-spec-json').value.trim();
      if (!raw) throw new Error('Paste a valid OpenAPI 3.x or JSON Schema JSON document');
      return JSON.parse(raw);
    }

    $('btn-run-diff').addEventListener('click', async () => {
      try {
        const slug = $('diff-api-slug').value.trim();
        const res = await apiFetch(`/api/apis/${encodeURIComponent(slug)}/diff`, {
          method: 'POST',
          body: { targetVersion: $('diff-target-version').value.trim(), targetSpec: parseCandidateSpec() }
        });
        $('diff-output').textContent = res.markdown;
        await refreshAll();
        showToast(`Diff complete: ${res.diff.breakingCount} breaking change(s)`);
      } catch (err) { showToast(err.message, true); }
    });

    $('btn-eval-gate').addEventListener('click', async () => {
      try {
        const slug = $('diff-api-slug').value.trim();
        const body = { apiSlug: slug, targetVersion: $('diff-target-version').value.trim() };
        if ($('diff-spec-json').value.trim()) body.candidateSpec = parseCandidateSpec();
        const res = await apiFetch('/api/gate/evaluate', { method: 'POST', body });
        $('diff-output').textContent = JSON.stringify(res, null, 2);
        showToast(`CI/CD Gate: ${res.decision}`, !res.passed);
      } catch (err) { showToast(err.message, true); }
    });

    $('btn-publish-version').addEventListener('click', async () => {
      try {
        const slug = $('diff-api-slug').value.trim();
        const res = await apiFetch(`/api/apis/${encodeURIComponent(slug)}/versions`, {
          method: 'POST',
          body: { version: $('diff-target-version').value.trim(), spec: parseCandidateSpec() }
        });
        $('diff-output').textContent = JSON.stringify(res.certificate, null, 2);
        await refreshAll();
        showToast(`Published ${slug}@${res.version.version} (${res.certificate.certId})`);
      } catch (err) { showToast(err.message, true); }
    });

    $('btn-submit-waiver').addEventListener('click', async () => {
      try {
        const res = await apiFetch('/api/waivers', {
          method: 'POST',
          body: {
            apiSlug: $('wvr-api-slug').value.trim(),
            targetVersion: $('wvr-version').value.trim(),
            migrationGuideUrl: $('wvr-guide').value.trim(),
            justification: $('wvr-reason').value.trim()
          }
        });
        await refreshAll();
        showToast(`Waiver ${res.waiver.id} submitted`);
      } catch (err) { showToast(err.message, true); }
    });

    $('btn-create-deprecation').addEventListener('click', async () => {
      try {
        const res = await apiFetch('/api/deprecations', {
          method: 'POST',
          body: {
            apiSlug: $('dep-api-slug').value.trim(),
            endpoint: $('dep-endpoint').value.trim(),
            successorEndpoint: $('dep-successor').value.trim(),
            sunsetDate: $('dep-sunset-date').value.trim()
          }
        });
        $('sunset-header-preview').textContent = JSON.stringify(res.deprecation.rfc8594Headers, null, 2);
        await refreshAll();
        showToast(`Scheduled deprecation ${res.deprecation.id}`);
      } catch (err) { showToast(err.message, true); }
    });

    $('btn-create-portal').addEventListener('click', async () => {
      try {
        const res = await apiFetch('/api/portals', {
          method: 'POST',
          body: { consumerId: $('prt-consumer-id').value, pin: $('prt-pin').value.trim() }
        });
        $('portal-created-output').textContent = `${window.location.origin}${res.portal.portalUrl}`;
        await refreshAll();
        showToast('Created zero-leakage partner portal');
      } catch (err) { showToast(err.message, true); }
    });

    $('btn-vault-store').addEventListener('click', async () => {
      try {
        const res = await apiFetch('/api/vault/documents', {
          method: 'POST',
          body: {
            title: $('vlt-title').value.trim(),
            apiSlug: $('vlt-slug').value.trim(),
            content: $('vlt-content').value
          }
        });
        await refreshAll();
        showToast(`Encrypted & stored ${res.document.id}`);
      } catch (err) { showToast(err.message, true); }
    });

    $('btn-vault-rotate').addEventListener('click', async () => {
      try {
        const res = await apiFetch('/api/vault/rotate-key', { method: 'POST', body: {} });
        await refreshAll();
        showToast(`Vault KEK rotated (${res.rewrappedCount} docs re-wrapped)`);
      } catch (err) { showToast(err.message, true); }
    });

    $('btn-jwks-rotate').addEventListener('click', async () => {
      try {
        const res = await apiFetch('/api/jwks/rotate', { method: 'POST', body: {} });
        $('cert-verify-output').textContent = JSON.stringify(res, null, 2);
        showToast(`Rotated Ed25519 JWKS active kid -> ${res.activeKid}`);
      } catch (err) { showToast(err.message, true); }
    });

    $('btn-register-webhook').addEventListener('click', async () => {
      try {
        const res = await apiFetch('/api/webhooks', {
          method: 'POST',
          body: { name: $('wh-name').value.trim(), url: $('wh-url').value.trim() }
        });
        await refreshAll();
        showToast(`Registered webhook ${res.webhook.id}`);
      } catch (err) { showToast(err.message, true); }
    });

    $('btn-verify-audit').addEventListener('click', async () => {
      try {
        const res = await apiFetch('/api/audit/verify');
        showToast(res.valid ? `Audit chain VERIFIED (${res.length} entries)` : `Audit chain FAILED: ${res.reason}`, !res.valid);
      } catch (err) { showToast(err.message, true); }
    });

    document.body.addEventListener('click', async (e) => {
      const t = e.target;
      if (t.dataset.waiverApprove || t.dataset.waiverReject) {
        const id = t.dataset.waiverApprove || t.dataset.waiverReject;
        const decision = t.dataset.waiverApprove ? 'APPROVED' : 'REJECTED';
        try {
          await apiFetch(`/api/waivers/${encodeURIComponent(id)}/decide`, { method: 'POST', body: { decision } });
          await refreshAll();
          showToast(`Waiver ${id} ${decision}`);
        } catch (err) { showToast(err.message, true); }
      } else if (t.dataset.depHeaders) {
        try {
          const res = await apiFetch(`/api/deprecations/${encodeURIComponent(t.dataset.depHeaders)}/headers`);
          $('sunset-header-preview').textContent = JSON.stringify(res, null, 2);
        } catch (err) { showToast(err.message, true); }
      } else if (t.dataset.depDecomm) {
        try {
          const res = await apiFetch(`/api/deprecations/${encodeURIComponent(t.dataset.depDecomm)}/decommission`, { method: 'POST', body: {} });
          $('sunset-header-preview').textContent = JSON.stringify(res.certificate, null, 2);
          await refreshAll();
          showToast(`Decommissioned (${res.certificate.certId})`);
        } catch (err) { showToast(err.message, true); }
      } else if (t.dataset.portalRevoke) {
        try {
          await apiFetch(`/api/portals/${encodeURIComponent(t.dataset.portalRevoke)}/revoke`, { method: 'POST', body: {} });
          await refreshAll();
          showToast('Portal revoked immediately');
        } catch (err) { showToast(err.message, true); }
      } else if (t.dataset.vaultReveal) {
        try {
          const res = await apiFetch(`/api/vault/documents/${encodeURIComponent(t.dataset.vaultReveal)}/reveal`, {
            method: 'POST',
            body: { reason: 'Studio compliance review' }
          });
          $('cert-verify-output').textContent = res.content;
          showToast(`Decrypted ${res.title}`);
        } catch (err) { showToast(err.message, true); }
      } else if (t.dataset.certVerify) {
        const cert = state.certificates.find((c) => c.certId === t.dataset.certVerify);
        if (!cert) return;
        try {
          const res = await apiFetch('/api/certificates/verify', { method: 'POST', body: { token: cert.token } });
          $('cert-verify-output').textContent = JSON.stringify(res, null, 2);
          showToast(res.valid ? `Ed25519 VALID (${res.certType})` : 'Verification FAILED', !res.valid);
        } catch (err) { showToast(err.message, true); }
      } else if (t.dataset.whRotate) {
        try {
          await apiFetch(`/api/webhooks/${encodeURIComponent(t.dataset.whRotate)}/rotate`, { method: 'POST', body: {} });
          await refreshAll();
          showToast('Webhook secret rotated with dual-secret grace');
        } catch (err) { showToast(err.message, true); }
      } else if (t.dataset.whTest) {
        try {
          const res = await apiFetch(`/api/webhooks/${encodeURIComponent(t.dataset.whTest)}/test`, { method: 'POST', body: {} });
          showToast(`Test delivery: ${res.deliveries[0] ? res.deliveries[0].status : 'sent'}`);
        } catch (err) { showToast(err.message, true); }
      } else if (t.dataset.export) {
        try {
          const txt = await apiFetch(t.dataset.export);
          $('export-preview').textContent = typeof txt === 'string' ? txt.slice(0, 4000) : JSON.stringify(txt, null, 2);
          showToast(`Loaded export ${t.dataset.export}`);
        } catch (err) { showToast(err.message, true); }
      }
    });
  }

  bindEvents();
  refreshAll().then(connectSse).catch(() => {});
})();
