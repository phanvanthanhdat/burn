(function runbookForgeStudio() {
  'use strict';

  const state = {
    apiKey: '',
    overview: null,
    services: [],
    runbooks: [],
    executions: [],
    approvals: [],
    radar: null,
    certificates: [],
    vaultDocuments: [],
    portals: [],
    webhooks: [],
    keys: [],
    audit: null,
    sse: null,
  };

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clearNode(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function showNotice(message, type) {
    const banner = document.getElementById('globalNotice');
    banner.textContent = message;
    banner.className = `status-banner ${type || ''}`;
  }

  function badgeClass(status) {
    const s = String(status || '').toLowerCase();
    if (['fresh', 'published', 'succeeded', 'covered', 'approved', 'allow', 'valid'].includes(s)) return 'badge badge-ok';
    if (['expiring_soon', 'pending', 'awaiting_approval', 'partial_stale', 'in_progress', 'succeeded_with_rollback'].includes(s)) return 'badge badge-warn';
    if (['stale', 'critically_stale', 'failed', 'aborted', 'rejected', 'block', 'uncovered_gap', 'stale_coverage'].includes(s)) return 'badge badge-danger';
    return 'badge badge-neutral';
  }

  async function api(path, opts) {
    const options = opts || {};
    const headers = Object.assign({}, options.headers || {});
    if (state.apiKey) {
      headers.Authorization = `Bearer ${state.apiKey}`;
    }
    if (options.body && !headers['Content-Type']) {
      headers['Content-Type'] = 'application/json';
    }
    const res = await fetch(path, {
      method: options.method || 'GET',
      headers,
      body: options.body ? JSON.stringify(options.body) : undefined,
    });
    const text = await res.text();
    let json = {};
    try {
      json = text ? JSON.parse(text) : {};
    } catch {
      json = { raw: text };
    }
    if (!res.ok && !options.allowNonOk) {
      throw new Error(json.error || `HTTP ${res.status}`);
    }
    return { status: res.status, ok: res.ok, data: json };
  }

  function switchView(viewName) {
    document.querySelectorAll('.nav-btn').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.view === viewName);
    });
    document.querySelectorAll('.view-panel').forEach((panel) => {
      panel.classList.toggle('active', panel.id === `view-${viewName}`);
    });
  }

  function populateSelect(selectEl, items, valueKey, labelFn) {
    clearNode(selectEl);
    items.forEach((item) => {
      const opt = el('option', null, labelFn(item));
      opt.value = item[valueKey];
      selectEl.appendChild(opt);
    });
  }

  function renderOverview() {
    if (!state.overview) return;
    const ws = state.overview.workspace;
    const radar = state.overview.radar;
    document.getElementById('workspaceTitle').textContent = ws.name;
    document.getElementById('workspaceMeta').textContent =
      `${ws.organizationName} | Frameworks: ${(ws.complianceFrameworks || []).join(', ')} | Active KID: ${state.overview.activeKid}`;

    const freezeBtn = document.getElementById('toggleFreezeBtn');
    freezeBtn.textContent = ws.globalExecutionFreeze ? 'Disable Execution Freeze' : 'Enable Execution Freeze';

    const exportPack = document.getElementById('exportPackLink');
    exportPack.href = `/api/exports/audit-pack.html?api_key=${encodeURIComponent(state.apiKey)}`;

    const kpiRoot = document.getElementById('overviewKpis');
    clearNode(kpiRoot);
    const kpis = [
      { label: 'Readiness Score', val: `${radar.readinessScore}/100 (${radar.grade})`, sub: `${radar.freshPct}% runbooks fresh` },
      { label: 'Published Runbooks', val: radar.publishedRunbooks, sub: `${radar.counts.stale + radar.counts.critically_stale} stale` },
      { label: 'Active Executions', val: radar.activeExecutionsCount, sub: `${radar.pendingApprovalsCount} awaiting break-glass` },
      { label: 'Completed Executions', val: radar.completedExecutionsCount, sub: `Avg MTTR: ${radar.avgExecutionDurationSec}s` },
      { label: 'Audit Hash Chain', val: state.overview.auditChain.valid ? 'VERIFIED' : 'BROKEN', sub: `${state.overview.auditChain.total} entries` },
    ];
    kpis.forEach((k) => {
      const card = el('div', 'card kpi-card');
      card.appendChild(el('div', 'kpi-label', k.label));
      card.appendChild(el('div', 'kpi-value', k.val));
      card.appendChild(el('div', 'kpi-sub', k.sub));
      kpiRoot.appendChild(card);
    });

    const execBody = document.getElementById('overviewExecutionsBody');
    clearNode(execBody);
    state.executions.slice(0, 6).forEach((e) => {
      const tr = el('tr');
      tr.appendChild(el('td', 'mono', e.incidentId));
      tr.appendChild(el('td', null, `${e.runbookSlug} v${e.runbookVersion}`));
      tr.appendChild(el('td', null, e.environment));
      const tdStatus = el('td');
      tdStatus.appendChild(el('span', badgeClass(e.status), e.status));
      tr.appendChild(tdStatus);
      tr.appendChild(el('td', 'mono', `${e.totalDurationSec}s`));
      execBody.appendChild(tr);
    });

    const aprBody = document.getElementById('overviewApprovalsBody');
    clearNode(aprBody);
    const pending = state.approvals.filter((a) => a.status === 'pending');
    if (pending.length === 0) {
      const tr = el('tr');
      const td = el('td', 'brand-sub', 'No pending break-glass approvals.');
      td.colSpan = 5;
      tr.appendChild(td);
      aprBody.appendChild(tr);
    } else {
      pending.forEach((a) => {
        const tr = el('tr');
        tr.appendChild(el('td', 'mono', a.incidentId));
        tr.appendChild(el('td', null, a.stepTitle));
        tr.appendChild(el('td', null, a.requester));
        const tdBlast = el('td');
        tdBlast.appendChild(el('span', badgeClass('stale'), a.blastRadius));
        tr.appendChild(tdBlast);
        const tdAct = el('td');
        const btn = el('button', 'btn btn-sm', 'Approve');
        btn.type = 'button';
        btn.addEventListener('click', () => handleApproveBreakGlass(a.id));
        tdAct.appendChild(btn);
        tr.appendChild(tdAct);
        aprBody.appendChild(tr);
      });
    }
  }

  function renderRunbooks() {
    const tbody = document.getElementById('runbooksTableBody');
    clearNode(tbody);
    state.runbooks.forEach((rb) => {
      const tr = el('tr');
      tr.appendChild(el('td', null, `${rb.title} (${rb.slug})`));
      tr.appendChild(el('td', null, rb.serviceName));
      tr.appendChild(el('td', 'mono', `v${rb.currentVersion} | ${rb.currentVersionSha256.slice(0, 12)}`));
      tr.appendChild(el('td', 'mono', `${rb.lint ? rb.lint.safetyScore : 100}/100`));
      const tdStatus = el('td');
      tdStatus.appendChild(el('span', badgeClass(rb.status), rb.status));
      tr.appendChild(tdStatus);
      const tdAct = el('td');
      const verBtn = el('button', 'btn btn-secondary btn-sm', 'Verify Freshness');
      verBtn.type = 'button';
      verBtn.addEventListener('click', () => handleVerifyFreshness(rb.id));
      tdAct.appendChild(verBtn);
      tr.appendChild(tdAct);
      tbody.appendChild(tr);
    });

    populateSelect(document.getElementById('rbService'), state.services, 'id', (s) => `${s.name} (${s.tier})`);
    populateSelect(
      document.getElementById('execRunbook'),
      state.runbooks.filter((r) => r.status === 'published'),
      'id',
      (r) => `${r.title} [v${r.currentVersion}]`
    );
    populateSelect(document.getElementById('gateService'), state.services, 'slug', (s) => `${s.name} (${s.slug})`);
  }

  function renderExecutions() {
    const tbody = document.getElementById('executionsTableBody');
    clearNode(tbody);
    state.executions.forEach((e) => {
      const tr = el('tr');
      tr.appendChild(el('td', null, `${e.incidentId} — ${e.incidentTitle}`));
      tr.appendChild(el('td', 'mono', `${e.runbookSlug} v${e.runbookVersion}`));
      tr.appendChild(el('td', null, `${e.environment} / ${e.severity}`));
      const tdStatus = el('td');
      tdStatus.appendChild(el('span', badgeClass(e.status), e.status));
      tr.appendChild(tdStatus);
      tr.appendChild(el('td', 'mono', e.certificateId || 'pending'));
      const tdAct = el('td', 'action-row');
      const mdLink = el('a', 'btn btn-secondary btn-sm', 'Postmortem MD');
      mdLink.href = `/api/executions/${encodeURIComponent(e.id)}/postmortem.md?api_key=${encodeURIComponent(state.apiKey)}`;
      mdLink.target = '_blank';
      mdLink.rel = 'noopener';
      tdAct.appendChild(mdLink);
      if (e.status === 'in_progress') {
        const doneBtn = el('button', 'btn btn-sm', 'Complete');
        doneBtn.type = 'button';
        doneBtn.addEventListener('click', () => handleCompleteExecution(e.id));
        tdAct.appendChild(doneBtn);
      }
      tr.appendChild(tdAct);
      tbody.appendChild(tr);
    });
  }

  function renderRadar() {
    if (!state.radar) return;
    const covBody = document.getElementById('coverageTableBody');
    clearNode(covBody);
    state.radar.coverageMatrix.forEach((c) => {
      const tr = el('tr');
      tr.appendChild(el('td', null, `${c.name} (${c.slug})`));
      tr.appendChild(el('td', 'mono', c.tier.toUpperCase()));
      tr.appendChild(el('td', null, c.team));
      tr.appendChild(el('td', 'mono', `${c.rtoMinutes}m`));
      tr.appendChild(el('td', 'mono', `${c.freshRunbooks}/${c.totalRunbooks}`));
      const tdSt = el('td');
      tdSt.appendChild(el('span', badgeClass(c.coverageStatus), c.coverageStatus));
      tr.appendChild(tdSt);
      covBody.appendChild(tr);
    });

    const freshBody = document.getElementById('freshnessTableBody');
    clearNode(freshBody);
    state.radar.items.forEach((i) => {
      const tr = el('tr');
      tr.appendChild(el('td', null, i.title));
      tr.appendChild(el('td', null, i.serviceName));
      tr.appendChild(el('td', null, i.ownerEmail));
      tr.appendChild(el('td', 'mono', i.lastVerifiedAt ? i.lastVerifiedAt.slice(0, 10) : 'never'));
      const tdSt = el('td');
      tdSt.appendChild(el('span', badgeClass(i.freshnessStatus), `${i.freshnessStatus} (${i.daysUntilDue}d)`));
      tr.appendChild(tdSt);
      const tdAct = el('td');
      const btn = el('button', 'btn btn-secondary btn-sm', 'Attest Drill');
      btn.type = 'button';
      btn.addEventListener('click', () => handleVerifyFreshness(i.runbookId));
      tdAct.appendChild(btn);
      tr.appendChild(tdAct);
      freshBody.appendChild(tr);
    });
  }

  function renderCertificates() {
    const tbody = document.getElementById('certificatesTableBody');
    clearNode(tbody);
    state.certificates.slice(0, 25).forEach((c) => {
      const tr = el('tr');
      tr.appendChild(el('td', 'mono', c.certId));
      const tdType = el('td');
      tdType.appendChild(el('span', 'badge badge-info', c.type));
      tr.appendChild(tdType);
      tr.appendChild(el('td', 'mono', c.kid));
      tr.appendChild(el('td', 'mono', c.issuedAt));
      tr.appendChild(el('td', 'mono', (c.payloadSha256 || '').slice(0, 20)));
      tbody.appendChild(tr);
    });
  }

  function renderVaultAndPortals() {
    const vBody = document.getElementById('vaultTableBody');
    clearNode(vBody);
    state.vaultDocuments.forEach((d) => {
      const tr = el('tr');
      tr.appendChild(el('td', null, d.title));
      tr.appendChild(el('td', 'mono', d.classification));
      tr.appendChild(el('td', 'mono', `v${d.version}`));
      tr.appendChild(el('td', 'mono', d.keyId));
      vBody.appendChild(tr);
    });

    const pBody = document.getElementById('portalsTableBody');
    clearNode(pBody);
    state.portals.forEach((p) => {
      const tr = el('tr');
      tr.appendChild(el('td', 'mono', p.slug));
      tr.appendChild(el('td', null, p.recipientOrg));
      const tdLink = el('td');
      const link = el('a', 'btn btn-secondary btn-sm', 'Open Portal');
      link.href = `/portal/${encodeURIComponent(p.slug)}`;
      link.target = '_blank';
      link.rel = 'noopener';
      tdLink.appendChild(link);
      tr.appendChild(tdLink);
      pBody.appendChild(tr);
    });
  }

  function renderGovernance() {
    const wBody = document.getElementById('webhooksTableBody');
    clearNode(wBody);
    state.webhooks.forEach((w) => {
      const tr = el('tr');
      tr.appendChild(el('td', null, w.name));
      tr.appendChild(el('td', 'mono', w.url));
      tr.appendChild(el('td', 'mono', w.format));
      wBody.appendChild(tr);
    });

    const kBody = document.getElementById('keysTableBody');
    clearNode(kBody);
    state.keys.forEach((k) => {
      const tr = el('tr');
      tr.appendChild(el('td', null, k.name));
      tr.appendChild(el('td', 'mono', k.role));
      tr.appendChild(el('td', 'mono', k.prefix));
      const tdSt = el('td');
      tdSt.appendChild(el('span', badgeClass(k.active ? 'fresh' : 'aborted'), k.active ? 'active' : 'revoked'));
      tr.appendChild(tdSt);
      kBody.appendChild(tr);
    });

    if (state.audit) {
      document.getElementById('auditChainSummary').textContent =
        `Chain Valid: ${state.audit.chain.valid} | Entries: ${state.audit.chain.total} | Head SHA-256: ${state.audit.chain.headHash}`;
      const aBody = document.getElementById('auditTableBody');
      clearNode(aBody);
      state.audit.entries.slice(0, 30).forEach((entry) => {
        const tr = el('tr');
        tr.appendChild(el('td', 'mono', entry.seq));
        tr.appendChild(el('td', 'mono', entry.timestamp));
        tr.appendChild(el('td', 'mono', entry.action));
        tr.appendChild(el('td', null, entry.actor));
        tr.appendChild(el('td', 'mono', entry.hash.slice(0, 18)));
        aBody.appendChild(tr);
      });
    }
  }

  async function refreshAll() {
    try {
      const [ov, svcs, rbs, execs, aprs, rad, certs, vault, portals, whs, keys, audit] = await Promise.all([
        api('/api/overview'),
        api('/api/services'),
        api('/api/runbooks'),
        api('/api/executions'),
        api('/api/approvals'),
        api('/api/radar'),
        api('/api/certificates'),
        api('/api/vault/documents'),
        api('/api/portals'),
        api('/api/webhooks'),
        api('/api/keys', { allowNonOk: true }),
        api('/api/audit'),
      ]);
      state.overview = ov.data;
      state.services = svcs.data.services || [];
      state.runbooks = rbs.data.runbooks || [];
      state.executions = execs.data.executions || [];
      state.approvals = aprs.data.approvals || [];
      state.radar = rad.data;
      state.certificates = certs.data.certificates || [];
      state.vaultDocuments = vault.data.documents || [];
      state.portals = portals.data.portals || [];
      state.webhooks = whs.data.webhooks || [];
      state.keys = keys.ok ? keys.data.keys || [] : [];
      state.audit = audit.data;

      renderOverview();
      renderRunbooks();
      renderExecutions();
      renderRadar();
      renderCertificates();
      renderVaultAndPortals();
      renderGovernance();
    } catch (err) {
      showNotice(`Failed to load telemetry: ${err.message}`, 'error');
    }
  }

  function connectSse() {
    if (state.sse) {
      state.sse.close();
      state.sse = null;
    }
    if (!state.apiKey) return;
    const statusEl = document.getElementById('sseStatus');
    const es = new EventSource(`/api/stream?api_key=${encodeURIComponent(state.apiKey)}`);
    state.sse = es;
    es.onopen = () => {
      statusEl.textContent = 'Stream: live (SSE)';
    };
    es.onerror = () => {
      statusEl.textContent = 'Stream: reconnecting...';
    };
    ['runbook.published', 'execution.started', 'approval.approved', 'execution.completed', 'sweep.completed'].forEach((evt) => {
      es.addEventListener(evt, () => {
        refreshAll();
      });
    });
  }

  async function handleApproveBreakGlass(approvalId) {
    try {
      const res = await api(`/api/approvals/${encodeURIComponent(approvalId)}/decide`, {
        method: 'POST',
        headers: { 'X-Actor-Email': 'director-sre@vanguardpay.io' },
        body: { decision: 'approve', notes: 'Approved via RunbookForge Command Studio' },
      });
      showNotice(`Break-glass approved! Signed certificate: ${res.data.certificate.certId}`, 'success');
      await refreshAll();
    } catch (err) {
      showNotice(err.message, 'error');
    }
  }

  async function handleVerifyFreshness(runbookId) {
    try {
      const res = await api(`/api/runbooks/${encodeURIComponent(runbookId)}/verify`, {
        method: 'POST',
        body: { drillMode: 'tabletop_walkthrough', notes: 'Verified in Command Studio' },
      });
      showNotice(`Freshness attested! Certificate: ${res.data.certificate.certId}`, 'success');
      await refreshAll();
    } catch (err) {
      showNotice(err.message, 'error');
    }
  }

  async function handleCompleteExecution(executionId) {
    try {
      const res = await api(`/api/executions/${encodeURIComponent(executionId)}/complete`, {
        method: 'POST',
        body: { outcome: 'succeeded', outcomeSummary: 'Completed via Command Studio' },
      });
      showNotice(`Execution finalized with Ed25519 certificate ${res.data.certificate.certId}`, 'success');
      await refreshAll();
    } catch (err) {
      showNotice(err.message, 'error');
    }
  }

  function buildNewRunbookPayload() {
    const cmd = document.getElementById('rbStepCmd').value.trim();
    const expected = document.getElementById('rbExpected').value.trim();
    const blast = document.getElementById('rbBlast').value;
    const isCritical = blast === 'critical';
    return {
      title: document.getElementById('rbTitle').value.trim(),
      serviceId: document.getElementById('rbService').value,
      category: document.getElementById('rbCategory').value,
      environments: ['prod', 'staging'],
      severityLevels: ['sev1', 'sev2'],
      status: 'published',
      parameters: [{ name: 'target_node', label: 'Target Node', type: 'identifier', required: true, defaultValue: 'node-01' }],
      steps: [
        {
          id: 'primary_action',
          title: 'Execute Primary Operational Step',
          kind: isCritical ? 'break_glass_mutation' : 'mitigation',
          blastRadius: blast,
          requiresDualControl: isCritical,
          rollbackStepId: 'rollback_step',
          commandTemplate: cmd,
          expectedOutput: expected,
        },
        {
          id: 'verify_health',
          title: 'Verify Service SLO Health',
          kind: 'verification',
          blastRadius: 'low',
          commandTemplate: 'svc-ctl health --target {{target_node}}',
          expectedOutput: 'Status OK',
        },
        {
          id: 'rollback_step',
          title: 'Rollback Action',
          kind: 'rollback',
          blastRadius: 'medium',
          commandTemplate: 'svc-ctl rollback --target {{target_node}}',
          expectedOutput: 'Rollback complete',
        },
      ],
    };
  }

  function bindEvents() {
    document.querySelectorAll('.nav-btn').forEach((btn) => {
      btn.addEventListener('click', () => switchView(btn.dataset.view));
    });

    document.getElementById('applyApiKeyBtn').addEventListener('click', () => {
      state.apiKey = document.getElementById('apiKeyInput').value.trim();
      connectSse();
      refreshAll();
    });

    document.getElementById('runSweepBtn').addEventListener('click', async () => {
      try {
        const res = await api('/api/radar/sweep', { method: 'POST', body: {} });
        showNotice(`Freshness sweep completed: Score ${res.data.readinessScore}/100, Alerts: ${res.data.alertsTriggered}`, 'success');
        await refreshAll();
      } catch (err) {
        showNotice(err.message, 'error');
      }
    });

    document.getElementById('toggleFreezeBtn').addEventListener('click', async () => {
      try {
        const active = !(state.overview && state.overview.workspace.globalExecutionFreeze);
        await api('/api/workspace/freeze', {
          method: 'POST',
          body: { active, reason: active ? 'Manual freeze from Command Studio' : '' },
        });
        showNotice(active ? 'Global execution freeze ENABLED' : 'Global execution freeze DISABLED', 'success');
        await refreshAll();
      } catch (err) {
        showNotice(err.message, 'error');
      }
    });

    document.getElementById('exportExecCsvBtn').addEventListener('click', () => {
      window.open(`/api/exports/executions.csv?api_key=${encodeURIComponent(state.apiKey)}`, '_blank', 'noopener');
    });

    document.getElementById('exportRbCsvBtn').addEventListener('click', () => {
      window.open(`/api/exports/runbooks.csv?api_key=${encodeURIComponent(state.apiKey)}`, '_blank', 'noopener');
    });

    document.getElementById('lintRunbookBtn').addEventListener('click', async () => {
      try {
        const res = await api('/api/runbooks/lint', { method: 'POST', body: buildNewRunbookPayload() });
        const out = document.getElementById('lintOutput');
        out.textContent = JSON.stringify(res.data, null, 2);
        out.classList.remove('hidden');
      } catch (err) {
        showNotice(err.message, 'error');
      }
    });

    document.getElementById('createRunbookForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const res = await api('/api/runbooks', { method: 'POST', body: buildNewRunbookPayload() });
        showNotice(`Runbook '${res.data.runbook.slug}' published (SHA: ${res.data.runbook.currentVersionSha256.slice(0, 12)})`, 'success');
        document.getElementById('rbTitle').value = '';
        await refreshAll();
      } catch (err) {
        showNotice(err.message, 'error');
      }
    });

    document.getElementById('startExecForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const res = await api('/api/executions', {
          method: 'POST',
          body: {
            runbookId: document.getElementById('execRunbook').value,
            incidentId: document.getElementById('execIncidentId').value.trim(),
            environment: document.getElementById('execEnv').value,
            severity: document.getElementById('execSeverity').value,
          },
        });
        showNotice(`Execution ${res.data.execution.id} started!`, 'success');
        await refreshAll();
      } catch (err) {
        showNotice(err.message, 'error');
      }
    });

    document.getElementById('evalGateForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const res = await api('/api/gate/evaluate', {
          method: 'POST',
          allowNonOk: true,
          body: {
            serviceSlug: document.getElementById('gateService').value,
            environment: document.getElementById('gateEnv').value,
          },
        });
        const out = document.getElementById('gateResultOutput');
        out.textContent = JSON.stringify(res.data, null, 2);
        out.classList.remove('hidden');
      } catch (err) {
        showNotice(err.message, 'error');
      }
    });

    document.getElementById('issuePostureBtn').addEventListener('click', async () => {
      try {
        const res = await api('/api/posture/certificate', { method: 'POST', body: {} });
        showNotice(`Issued posture certificate ${res.data.certificate.certId}`, 'success');
        await refreshAll();
      } catch (err) {
        showNotice(err.message, 'error');
      }
    });

    document.getElementById('rotateJwksBtn').addEventListener('click', async () => {
      try {
        const res = await api('/api/signing-keys/rotate', { method: 'POST', body: {} });
        showNotice(`Ed25519 JWKS rotated to active KID ${res.data.activeKid}`, 'success');
        await refreshAll();
      } catch (err) {
        showNotice(err.message, 'error');
      }
    });

    document.getElementById('vaultUploadForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const res = await api('/api/vault/documents', {
          method: 'POST',
          body: {
            title: document.getElementById('vaultTitle').value.trim(),
            classification: document.getElementById('vaultClass').value,
            content: document.getElementById('vaultContent').value,
          },
        });
        showNotice(`Encrypted RCA artifact stored (${res.data.document.id})`, 'success');
        document.getElementById('vaultTitle').value = '';
        document.getElementById('vaultContent').value = '';
        await refreshAll();
      } catch (err) {
        showNotice(err.message, 'error');
      }
    });

    document.getElementById('rotateKekBtn').addEventListener('click', async () => {
      try {
        const res = await api('/api/vault/rotate-kek', { method: 'POST', body: {} });
        showNotice(`Vault KEK rotated to ${res.data.activeKeyId} (${res.data.rewrappedVersions} versions re-wrapped)`, 'success');
        await refreshAll();
      } catch (err) {
        showNotice(err.message, 'error');
      }
    });

    document.getElementById('createPortalForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const res = await api('/api/portals', {
          method: 'POST',
          body: {
            title: document.getElementById('portalTitle').value.trim(),
            recipientOrg: document.getElementById('portalOrg').value.trim(),
            pin: document.getElementById('portalPin').value.trim(),
          },
        });
        showNotice(`Scoped Auditor Portal created: /portal/${res.data.portal.slug}`, 'success');
        document.getElementById('portalTitle').value = '';
        await refreshAll();
      } catch (err) {
        showNotice(err.message, 'error');
      }
    });

    document.getElementById('createWebhookForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const res = await api('/api/webhooks', {
          method: 'POST',
          body: {
            name: document.getElementById('whName').value.trim(),
            url: document.getElementById('whUrl').value.trim(),
            format: document.getElementById('whFormat').value,
          },
        });
        showNotice(`Webhook registered (${res.data.webhook.id})`, 'success');
        document.getElementById('whName').value = '';
        document.getElementById('whUrl').value = '';
        await refreshAll();
      } catch (err) {
        showNotice(err.message, 'error');
      }
    });

    document.getElementById('createKeyForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const res = await api('/api/keys', {
          method: 'POST',
          body: {
            name: document.getElementById('keyName').value.trim(),
            role: document.getElementById('keyRole').value,
          },
        });
        const out = document.getElementById('newKeyOutput');
        out.textContent = `Save token now (shown once):\n${res.data.key.token}`;
        out.classList.remove('hidden');
        document.getElementById('keyName').value = '';
        await refreshAll();
      } catch (err) {
        showNotice(err.message, 'error');
      }
    });

    document.getElementById('verifyAuditBtn').addEventListener('click', async () => {
      try {
        const res = await api('/api/audit/verify');
        showNotice(`Audit Chain Valid: ${res.data.valid} (${res.data.total} entries)`, res.data.valid ? 'success' : 'error');
      } catch (err) {
        showNotice(err.message, 'error');
      }
    });
  }

  async function init() {
    bindEvents();
    try {
      const boot = await fetch('/api/demo/bootstrap');
      if (boot.ok) {
        const data = await boot.json();
        if (data.adminKey) {
          state.apiKey = data.adminKey;
          document.getElementById('apiKeyInput').value = data.adminKey;
        }
      }
    } catch {
      // manual API key entry fallback
    }
    if (state.apiKey) {
      connectSse();
      await refreshAll();
    }
  }

  document.addEventListener('DOMContentLoaded', init);
})();
