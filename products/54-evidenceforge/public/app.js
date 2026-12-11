(function () {
  'use strict';

  const state = {
    apiKey: '',
    workspace: null,
    radar: null,
    controls: [],
    windows: [],
    runs: [],
    pbcs: [],
    exceptions: [],
    vault: [],
    portals: [],
    webhooks: [],
    apiKeys: [],
    auditLog: [],
    eventSource: null,
  };

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clearNode(node) {
    while (node && node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function showBanner(msg, kind) {
    const b = document.getElementById('status-banner');
    if (!b) return;
    b.className = 'status-banner visible';
    if (kind === 'error') b.classList.add('error');
    if (kind === 'success') b.classList.add('success');
    b.textContent = msg;
  }

  function statusBadge(status) {
    const s = String(status || '').toLowerCase();
    let cls = 'badge badge-info';
    if (['passing', 'pass', 'accepted', 'approved', 'allow', 'verified', 'fresh'].includes(s)) cls = 'badge badge-pass';
    else if (['failing', 'fail', 'rejected', 'block', 'critical', 'stale'].includes(s)) cls = 'badge badge-fail';
    else if (['waived', 'pending', 'requested', 'clarification_needed', 'expiring_soon', 'high'].includes(s)) cls = 'badge badge-warn';
    else if (['submitted', 'fieldwork'].includes(s)) cls = 'badge badge-purple';
    return el('span', cls, s.toUpperCase());
  }

  async function apiFetch(urlPath, opts = {}) {
    const headers = Object.assign({ 'X-API-Key': state.apiKey }, opts.headers || {});
    if (opts.body && !headers['Content-Type']) {
      headers['Content-Type'] = 'application/json';
    }
    const resp = await fetch(urlPath, {
      method: opts.method || 'GET',
      headers,
      body: opts.body ? JSON.stringify(opts.body) : undefined,
    });
    const text = await resp.text();
    let data = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch {
      data = text;
    }
    if (!resp.ok) {
      const msg = (data && data.message) || (data && data.error) || `HTTP ${resp.status}`;
      const err = new Error(msg);
      err.status = resp.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  function triggerDownload(urlPath, filename) {
    fetch(urlPath, { headers: { 'X-API-Key': state.apiKey } })
      .then((res) => res.blob())
      .then((blob) => {
        const objUrl = URL.createObjectURL(blob);
        const link = document.createElement('a');
        link.href = objUrl;
        link.download = filename;
        document.body.appendChild(link);
        link.click();
        link.remove();
        URL.revokeObjectURL(objUrl);
      })
      .catch((err) => showBanner(`Export failed: ${err.message}`, 'error'));
  }

  function renderOverview() {
    const radar = state.radar;
    if (!radar) return;
    const kpiGrid = document.getElementById('overview-kpis');
    clearNode(kpiGrid);
    const cards = [
      { label: 'Overall Readiness', val: `${radar.overallReadinessScore}%`, sub: `${radar.passingControls}/${radar.totalControls} passing` },
      { label: 'Waived Controls', val: String(radar.waivedControls), sub: `${radar.failingControlsCount} unmitigated failing` },
      { label: 'Stale / Expiring', val: `${radar.staleControlsCount} / ${radar.expiringControlsCount}`, sub: `${radar.untestedControlsCount} untested` },
      { label: 'Overdue Auditor PBC', val: String(radar.overduePbcCount), sub: `${state.pbcs.length} total requests` },
      { label: 'Audit Freeze', val: state.workspace && state.workspace.globalAuditFreeze ? 'FROZEN' : 'OPEN', sub: state.workspace && state.workspace.globalAuditFreezeReason ? state.workspace.globalAuditFreezeReason : 'Normal collection' },
    ];
    for (const c of cards) {
      const card = el('div', 'kpi-card');
      card.appendChild(el('div', 'kpi-label', c.label));
      card.appendChild(el('div', 'kpi-value', c.val));
      card.appendChild(el('div', 'kpi-sub', c.sub));
      kpiGrid.appendChild(card);
    }

    const fwBody = document.getElementById('framework-table-body');
    clearNode(fwBody);
    for (const fw of radar.frameworks || []) {
      const tr = el('tr');
      tr.appendChild(el('td', '', `${fw.framework} — ${fw.name}`));
      const scoreTd = el('td');
      scoreTd.appendChild(statusBadge(fw.readinessScore >= 85 ? 'passing' : 'failing'));
      scoreTd.appendChild(document.createTextNode(` ${fw.readinessScore}%`));
      tr.appendChild(scoreTd);
      tr.appendChild(el('td', '', fw.counts.passing));
      tr.appendChild(el('td', '', fw.counts.waived));
      tr.appendChild(el('td', '', fw.counts.failing));
      tr.appendChild(el('td', '', fw.counts.stale));
      tr.appendChild(el('td', '', `${fw.pbcSummary.open} open (${fw.pbcSummary.overdue} overdue)`));
      fwBody.appendChild(tr);
    }

    const winBody = document.getElementById('windows-table-body');
    clearNode(winBody);
    for (const w of state.windows || []) {
      const tr = el('tr');
      tr.appendChild(el('td', '', w.name));
      tr.appendChild(el('td', '', w.framework));
      tr.appendChild(el('td', '', w.auditorFirm));
      tr.appendChild(el('td', 'mono', `${w.periodStart.slice(0, 10)} -> ${w.periodEnd.slice(0, 10)}`));
      const stTd = el('td');
      stTd.appendChild(statusBadge(w.status));
      tr.appendChild(stTd);
      const actTd = el('td', 'inline-actions');
      const covBtn = el('button', 'btn btn-sm', 'Sampling Coverage');
      covBtn.type = 'button';
      covBtn.addEventListener('click', async () => {
        try {
          const cov = await apiFetch(`/api/audit-windows/${encodeURIComponent(w.id)}/coverage`);
          const box = document.getElementById('window-coverage-output');
          box.textContent = JSON.stringify(cov, null, 2);
          box.classList.remove('hidden');
        } catch (err) {
          showBanner(err.message, 'error');
        }
      });
      const certBtn = el('button', 'btn btn-sm btn-primary', 'Seal EFAR1 Cert');
      certBtn.type = 'button';
      certBtn.addEventListener('click', async () => {
        try {
          const res = await apiFetch(`/api/audit-windows/${encodeURIComponent(w.id)}/readiness-certificate`, { method: 'POST', body: {} });
          showBanner(`Issued EFAR1 Audit Readiness Certificate ${res.certificate.certId}`, 'success');
          await refreshAll();
        } catch (err) {
          showBanner(err.message, 'error');
        }
      });
      actTd.appendChild(covBtn);
      actTd.appendChild(certBtn);
      tr.appendChild(actTd);
      winBody.appendChild(tr);
    }
  }

  function renderControls() {
    const tbody = document.getElementById('controls-table-body');
    clearNode(tbody);
    const selects = [
      document.getElementById('test-control-select'),
      document.getElementById('pbc-control'),
      document.getElementById('exc-control'),
    ];
    for (const s of selects) clearNode(s);

    for (const c of state.controls || []) {
      const tr = el('tr');
      tr.appendChild(el('td', 'mono', c.controlCode));
      tr.appendChild(el('td', '', c.title));
      const sevTd = el('td');
      sevTd.appendChild(statusBadge(c.severity));
      tr.appendChild(sevTd);
      const stTd = el('td');
      stTd.appendChild(statusBadge(c.status));
      tr.appendChild(stTd);
      const mapText = (c.frameworkMappings || []).map((m) => `${m.framework}:${m.criterion}`).join(', ');
      tr.appendChild(el('td', 'mono', mapText));
      tr.appendChild(el('td', '', `${c.frequencyDays}d`));
      tr.appendChild(el('td', '', c.ownerEmail));
      tbody.appendChild(tr);

      for (const s of selects) {
        if (!s) continue;
        const opt = document.createElement('option');
        opt.value = c.id;
        opt.textContent = `${c.controlCode} — ${c.title}`;
        s.appendChild(opt);
      }
    }
  }

  function renderRuns() {
    const tbody = document.getElementById('runs-table-body');
    clearNode(tbody);
    for (const r of state.runs || []) {
      const tr = el('tr');
      tr.appendChild(el('td', 'mono', r.id));
      tr.appendChild(el('td', 'mono', r.controlCode));
      const resTd = el('td');
      resTd.appendChild(statusBadge(r.status));
      tr.appendChild(resTd);
      tr.appendChild(el('td', '', `${r.passedAssertions}/${r.totalAssertions}`));
      tr.appendChild(el('td', 'mono', (r.failingEntities || []).join(', ') || 'None'));
      tr.appendChild(el('td', 'mono', r.certificateId || '-'));
      tr.appendChild(el('td', 'mono', (r.evaluatedAt || '').slice(0, 19).replace('T', ' ')));
      tbody.appendChild(tr);
    }
  }

  function renderPbcs() {
    const tbody = document.getElementById('pbc-table-body');
    clearNode(tbody);
    for (const p of state.pbcs || []) {
      const tr = el('tr');
      tr.appendChild(el('td', 'mono', p.pbcCode));
      tr.appendChild(el('td', '', p.title));
      tr.appendChild(el('td', '', p.framework));
      tr.appendChild(el('td', 'mono', p.controlCode || '-'));
      const stTd = el('td');
      stTd.appendChild(statusBadge(p.status));
      tr.appendChild(stTd);
      tr.appendChild(el('td', 'mono', p.evidenceBundleSha256 ? p.evidenceBundleSha256.slice(0, 14) : '-'));
      tr.appendChild(el('td', 'mono', p.certificateId || '-'));
      const actTd = el('td', 'inline-actions');
      if (p.status === 'submitted') {
        const accBtn = el('button', 'btn btn-sm btn-success', 'Accept');
        accBtn.type = 'button';
        accBtn.addEventListener('click', async () => {
          try {
            const res = await apiFetch(`/api/pbc/${encodeURIComponent(p.id)}/review`, {
              method: 'POST',
              body: { decision: 'accept', notes: 'Accepted in EvidenceForge Command Studio' },
            });
            showBanner(`Accepted ${p.pbcCode} (${res.certificate.certId})`, 'success');
            await refreshAll();
          } catch (err) {
            showBanner(err.message, 'error');
          }
        });
        actTd.appendChild(accBtn);
      } else if (p.status === 'requested' || p.status === 'clarification_needed') {
        const subBtn = el('button', 'btn btn-sm btn-primary', 'Attach Latest Run');
        subBtn.type = 'button';
        subBtn.addEventListener('click', async () => {
          const matchingRun = (state.runs || []).find((r) => r.controlId === p.controlId) || state.runs[0];
          if (!matchingRun) {
            showBanner('No control test run available to attach', 'error');
            return;
          }
          try {
            await apiFetch(`/api/pbc/${encodeURIComponent(p.id)}/submit`, {
              method: 'POST',
              body: { testRunIds: [matchingRun.id], notes: `Attached ${matchingRun.id} from studio` },
            });
            showBanner(`Submitted evidence for ${p.pbcCode}`, 'success');
            await refreshAll();
          } catch (err) {
            showBanner(err.message, 'error');
          }
        });
        actTd.appendChild(subBtn);
      }
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    }
  }

  function renderExceptions() {
    const tbody = document.getElementById('exceptions-table-body');
    clearNode(tbody);
    for (const ex of state.exceptions || []) {
      const tr = el('tr');
      tr.appendChild(el('td', 'mono', ex.controlCode));
      const stTd = el('td');
      stTd.appendChild(statusBadge(ex.status));
      tr.appendChild(stTd);
      tr.appendChild(el('td', '', ex.requestedBy));
      tr.appendChild(el('td', '', ex.compensatingControl));
      tr.appendChild(el('td', 'mono', (ex.expiresAt || '').slice(0, 10)));
      tr.appendChild(el('td', 'mono', ex.certificateId || '-'));
      const actTd = el('td', 'inline-actions');
      if (ex.status === 'pending') {
        const appBtn = el('button', 'btn btn-sm btn-success', 'Approve');
        appBtn.type = 'button';
        appBtn.addEventListener('click', async () => {
          try {
            const res = await apiFetch(`/api/exceptions/${encodeURIComponent(ex.id)}/decide`, {
              method: 'POST',
              body: { decision: 'approve', approver: 'ciso-reviewer@meridian.local', notes: 'Approved via studio' },
            });
            showBanner(`Approved exception ${ex.id} (${res.certificate.certId})`, 'success');
            await refreshAll();
          } catch (err) {
            showBanner(err.message, 'error');
          }
        });
        actTd.appendChild(appBtn);
      }
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    }
  }

  function renderVaultAndPortals() {
    const vBody = document.getElementById('vault-table-body');
    clearNode(vBody);
    for (const v of state.vault || []) {
      const tr = el('tr');
      tr.appendChild(el('td', '', v.title));
      const cTd = el('td');
      cTd.appendChild(statusBadge(v.classification));
      tr.appendChild(cTd);
      tr.appendChild(el('td', 'mono', v.keyId));
      const aTd = el('td');
      const decBtn = el('button', 'btn btn-sm', 'Decrypt');
      decBtn.type = 'button';
      decBtn.addEventListener('click', async () => {
        try {
          const res = await apiFetch(`/api/vault/${encodeURIComponent(v.id)}/decrypt`, { method: 'POST', body: {} });
          const box = document.getElementById('vault-decrypt-output');
          box.textContent = JSON.stringify(res.artifact, null, 2);
          box.classList.remove('hidden');
        } catch (err) {
          showBanner(err.message, 'error');
        }
      });
      aTd.appendChild(decBtn);
      tr.appendChild(aTd);
      vBody.appendChild(tr);
    }

    const pBody = document.getElementById('portals-table-body');
    clearNode(pBody);
    for (const p of state.portals || []) {
      const tr = el('tr');
      tr.appendChild(el('td', 'mono', p.slug));
      tr.appendChild(el('td', '', p.auditorFirm));
      tr.appendChild(el('td', 'mono', (p.allowedFrameworks || []).join(', ')));
      const aTd = el('td');
      const link = document.createElement('a');
      link.href = `/portal/${encodeURIComponent(p.slug)}`;
      link.target = '_blank';
      link.rel = 'noopener noreferrer';
      link.className = 'btn btn-sm btn-primary';
      link.textContent = 'Open Room';
      aTd.appendChild(link);
      tr.appendChild(aTd);
      pBody.appendChild(tr);
    }
  }

  function renderSecurity() {
    const kBody = document.getElementById('keys-table-body');
    clearNode(kBody);
    for (const k of state.apiKeys || []) {
      const tr = el('tr');
      tr.appendChild(el('td', '', k.name));
      tr.appendChild(el('td', 'mono', k.role));
      tr.appendChild(el('td', 'mono', k.prefix));
      const sTd = el('td');
      sTd.appendChild(statusBadge(k.active ? 'passing' : 'rejected'));
      tr.appendChild(sTd);
      kBody.appendChild(tr);
    }

    const wBody = document.getElementById('webhooks-table-body');
    clearNode(wBody);
    for (const w of state.webhooks || []) {
      const tr = el('tr');
      tr.appendChild(el('td', '', w.name));
      tr.appendChild(el('td', 'mono', w.url));
      tr.appendChild(el('td', '', w.format));
      const aTd = el('td', 'inline-actions');
      const testBtn = el('button', 'btn btn-sm', 'Test');
      testBtn.type = 'button';
      testBtn.addEventListener('click', async () => {
        try {
          const res = await apiFetch(`/api/webhooks/${encodeURIComponent(w.id)}/test`, { method: 'POST', body: {} });
          showBanner(`Webhook test delivery status: ${res.delivery.status}`, 'success');
        } catch (err) {
          showBanner(err.message, 'error');
        }
      });
      aTd.appendChild(testBtn);
      tr.appendChild(aTd);
      wBody.appendChild(tr);
    }

    const aBody = document.getElementById('audit-table-body');
    clearNode(aBody);
    for (const entry of state.auditLog || []) {
      const tr = el('tr');
      tr.appendChild(el('td', 'mono', entry.seq));
      tr.appendChild(el('td', 'mono', entry.action));
      tr.appendChild(el('td', '', entry.actor));
      tr.appendChild(el('td', 'mono', (entry.timestamp || '').slice(0, 19).replace('T', ' ')));
      tr.appendChild(el('td', 'mono', (entry.hash || '').slice(0, 16)));
      aBody.appendChild(tr);
    }
  }

  function connectSse() {
    if (state.eventSource) {
      state.eventSource.close();
      state.eventSource = null;
    }
    if (!state.apiKey) return;
    const indicator = document.getElementById('sse-indicator');
    const es = new EventSource(`/api/stream?apiKey=${encodeURIComponent(state.apiKey)}`);
    es.onopen = () => {
      indicator.textContent = 'Stream: Live SSE Connected';
    };
    es.onerror = () => {
      indicator.textContent = 'Stream: Reconnecting...';
    };
    es.addEventListener('control_test.passed', () => refreshAll());
    es.addEventListener('control_test.failed', () => refreshAll());
    es.addEventListener('pbc.reviewed', () => refreshAll());
    state.eventSource = es;
  }

  async function refreshAll() {
    if (!state.apiKey) return;
    try {
      const [wsData, radar, ctrls, wins, runs, pbcs, excs, audit] = await Promise.all([
        apiFetch('/api/workspace'),
        apiFetch('/api/radar'),
        apiFetch('/api/controls'),
        apiFetch('/api/audit-windows'),
        apiFetch('/api/test-runs'),
        apiFetch('/api/pbc'),
        apiFetch('/api/exceptions'),
        apiFetch('/api/audit-log?limit=40'),
      ]);
      state.workspace = wsData.workspace;
      state.radar = radar;
      state.controls = ctrls.controls || [];
      state.windows = wins.auditWindows || [];
      state.runs = runs.testRuns || [];
      state.pbcs = pbcs.pbcRequests || [];
      state.exceptions = excs.exceptions || [];
      state.auditLog = audit.entries || [];

      document.getElementById('ws-title').textContent = state.workspace.name;
      document.getElementById('ws-meta').textContent = `${state.workspace.organizationName} · Key: ${wsData.activeKid} · Frameworks: ${(state.workspace.enabledFrameworks || []).join(', ')}`;
      document.getElementById('chain-indicator').textContent = `Audit Chain: ${audit.chain.valid ? 'VERIFIED' : 'BROKEN'} (${audit.chain.total})`;

      try {
        const vData = await apiFetch('/api/vault');
        state.vault = vData.artifacts || [];
      } catch {
        state.vault = [];
      }
      try {
        const pData = await apiFetch('/api/portals');
        state.portals = pData.portals || [];
      } catch {
        state.portals = [];
      }
      try {
        const wData = await apiFetch('/api/webhooks');
        state.webhooks = wData.webhooks || [];
      } catch {
        state.webhooks = [];
      }
      try {
        const kData = await apiFetch('/api/api-keys');
        state.apiKeys = kData.apiKeys || [];
      } catch {
        state.apiKeys = [];
      }

      renderOverview();
      renderControls();
      renderRuns();
      renderPbcs();
      renderExceptions();
      renderVaultAndPortals();
      renderSecurity();
    } catch (err) {
      showBanner(`Failed to load workspace: ${err.message}`, 'error');
    }
  }

  function wireEvents() {
    document.querySelectorAll('.nav-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        const target = btn.getAttribute('data-view');
        document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));
        document.querySelectorAll('.view-section').forEach((sec) => sec.classList.remove('active'));
        btn.classList.add('active');
        const sec = document.getElementById(`view-${target}`);
        if (sec) sec.classList.add('active');
      });
    });

    document.getElementById('apply-key-btn').addEventListener('click', async () => {
      state.apiKey = document.getElementById('api-key-input').value.trim();
      connectSse();
      await refreshAll();
    });

    document.getElementById('refresh-all-btn').addEventListener('click', () => refreshAll());

    document.getElementById('sweep-btn').addEventListener('click', async () => {
      try {
        const res = await apiFetch('/api/radar/sweep', { method: 'POST', body: {} });
        showBanner(`Compliance freshness sweep completed (${res.eventsToEmit.length} new alerts)`, 'success');
        await refreshAll();
      } catch (err) {
        showBanner(err.message, 'error');
      }
    });

    document.getElementById('posture-cert-btn').addEventListener('click', async () => {
      try {
        const res = await apiFetch('/api/certificates/posture', { method: 'POST', body: {} });
        showBanner(`Sealed EFPS1 Posture Certificate: ${res.certificate.certId}`, 'success');
        await refreshAll();
      } catch (err) {
        showBanner(err.message, 'error');
      }
    });

    document.getElementById('export-pack-btn').addEventListener('click', () => {
      triggerDownload('/api/exports/audit-pack.html?framework=SOC2', 'evidenceforge-soc2-audit-pack.html');
    });
    document.getElementById('download-controls-csv').addEventListener('click', () => {
      triggerDownload('/api/exports/controls.csv', 'evidenceforge-controls.csv');
    });
    document.getElementById('download-pbc-csv').addEventListener('click', () => {
      triggerDownload('/api/exports/pbc.csv', 'evidenceforge-pbc.csv');
    });
    document.getElementById('download-runs-csv').addEventListener('click', () => {
      triggerDownload('/api/exports/test-runs.csv', 'evidenceforge-test-runs.csv');
    });
    document.getElementById('download-audit-csv').addEventListener('click', () => {
      triggerDownload('/api/exports/audit-log.csv', 'evidenceforge-audit-log.csv');
    });

    document.getElementById('create-control-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const rules = JSON.parse(document.getElementById('ctrl-rules').value);
        const res = await apiFetch('/api/controls', {
          method: 'POST',
          body: {
            controlCode: document.getElementById('ctrl-code').value.trim(),
            title: document.getElementById('ctrl-title').value.trim(),
            severity: document.getElementById('ctrl-severity').value,
            frequencyDays: Number(document.getElementById('ctrl-freq').value),
            frameworkMappings: [{ framework: document.getElementById('ctrl-framework').value, criterion: document.getElementById('ctrl-criterion').value.trim() }],
            assertionRules: rules,
          },
        });
        showBanner(`Created control ${res.control.controlCode}`, 'success');
        await refreshAll();
      } catch (err) {
        showBanner(err.message, 'error');
      }
    });

    document.getElementById('run-test-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const ctrlId = document.getElementById('test-control-select').value;
        const snapshot = JSON.parse(document.getElementById('test-snapshot-input').value);
        const res = await apiFetch(`/api/controls/${encodeURIComponent(ctrlId)}/test`, {
          method: 'POST',
          body: { snapshot },
        });
        const box = document.getElementById('test-run-output');
        box.textContent = JSON.stringify(res.run, null, 2);
        box.classList.remove('hidden');
        showBanner(`Control test ${res.run.status.toUpperCase()} (${res.certificate.certId})`, res.run.status === 'pass' ? 'success' : 'error');
        await refreshAll();
      } catch (err) {
        showBanner(err.message, 'error');
      }
    });

    document.getElementById('create-pbc-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const res = await apiFetch('/api/pbc', {
          method: 'POST',
          body: {
            title: document.getElementById('pbc-title').value.trim(),
            framework: document.getElementById('pbc-framework').value,
            controlId: document.getElementById('pbc-control').value,
            priority: document.getElementById('pbc-priority').value,
            description: document.getElementById('pbc-desc').value.trim(),
          },
        });
        showBanner(`Created auditor request ${res.pbc.pbcCode}`, 'success');
        await refreshAll();
      } catch (err) {
        showBanner(err.message, 'error');
      }
    });

    document.getElementById('gate-eval-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const res = await apiFetch('/api/gates/evaluate', {
          method: 'POST',
          body: {
            framework: document.getElementById('gate-framework').value,
            minScore: Number(document.getElementById('gate-min-score').value),
            soft: true,
          },
        });
        const box = document.getElementById('gate-eval-output');
        box.textContent = JSON.stringify(res.evaluation, null, 2);
        box.classList.remove('hidden');
        showBanner(`Gate decision: ${res.evaluation.decision} (${res.evaluation.readinessScore}%)`, res.evaluation.decision === 'ALLOW' ? 'success' : 'error');
      } catch (err) {
        showBanner(err.message, 'error');
      }
    });

    document.getElementById('toggle-freeze-btn').addEventListener('click', async () => {
      try {
        const next = !(state.workspace && state.workspace.globalAuditFreeze);
        await apiFetch('/api/workspace/freeze', {
          method: 'POST',
          body: { enabled: next, reason: next ? 'Frozen from Command Studio' : '' },
        });
        showBanner(`Global Audit Freeze is now ${next ? 'ENABLED' : 'DISABLED'}`, 'success');
        await refreshAll();
      } catch (err) {
        showBanner(err.message, 'error');
      }
    });

    document.getElementById('request-exception-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const res = await apiFetch('/api/exceptions', {
          method: 'POST',
          body: {
            controlId: document.getElementById('exc-control').value,
            durationDays: Number(document.getElementById('exc-days').value),
            justification: document.getElementById('exc-justification').value.trim(),
            compensatingControl: document.getElementById('exc-compensating').value.trim(),
          },
        });
        showBanner(`Submitted exception ${res.exception.id} for dual-control review`, 'success');
        await refreshAll();
      } catch (err) {
        showBanner(err.message, 'error');
      }
    });

    document.getElementById('create-vault-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const res = await apiFetch('/api/vault', {
          method: 'POST',
          body: {
            title: document.getElementById('vault-title').value.trim(),
            classification: document.getElementById('vault-class').value,
            content: document.getElementById('vault-content').value,
          },
        });
        showBanner(`Encrypted artifact ${res.artifact.id} with AES-256-GCM AAD`, 'success');
        await refreshAll();
      } catch (err) {
        showBanner(err.message, 'error');
      }
    });

    document.getElementById('rotate-kek-btn').addEventListener('click', async () => {
      try {
        const res = await apiFetch('/api/vault/rotate-kek', { method: 'POST', body: {} });
        showBanner(`Rotated vault KEK to ${res.activeKeyId} (${res.rewrappedCount} re-wrapped)`, 'success');
        await refreshAll();
      } catch (err) {
        showBanner(err.message, 'error');
      }
    });

    document.getElementById('create-portal-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const res = await apiFetch('/api/portals', {
          method: 'POST',
          body: {
            name: document.getElementById('portal-name').value.trim(),
            auditorFirm: document.getElementById('portal-firm').value.trim(),
            allowedFrameworks: [document.getElementById('portal-framework').value],
            pin: document.getElementById('portal-pin').value.trim(),
          },
        });
        showBanner(`Provisioned auditor portal /portal/${res.portal.slug}`, 'success');
        await refreshAll();
      } catch (err) {
        showBanner(err.message, 'error');
      }
    });

    document.getElementById('rotate-jwks-btn').addEventListener('click', async () => {
      try {
        const res = await apiFetch('/api/signing-keys/rotate', { method: 'POST', body: {} });
        showBanner(`Rotated active Ed25519 signing key to ${res.activeKid}`, 'success');
        await refreshAll();
      } catch (err) {
        showBanner(err.message, 'error');
      }
    });

    document.getElementById('create-key-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const res = await apiFetch('/api/api-keys', {
          method: 'POST',
          body: {
            name: document.getElementById('key-name').value.trim(),
            role: document.getElementById('key-role').value,
          },
        });
        const box = document.getElementById('created-key-output');
        box.textContent = `Issued API Key (copy once): ${res.apiKey.token}`;
        box.classList.remove('hidden');
        showBanner(`Issued ${res.apiKey.role} API key`, 'success');
        await refreshAll();
      } catch (err) {
        showBanner(err.message, 'error');
      }
    });

    document.getElementById('create-webhook-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const res = await apiFetch('/api/webhooks', {
          method: 'POST',
          body: {
            name: document.getElementById('wh-name').value.trim(),
            url: document.getElementById('wh-url').value.trim(),
            format: document.getElementById('wh-format').value,
          },
        });
        showBanner(`Registered webhook ${res.webhook.id}`, 'success');
        await refreshAll();
      } catch (err) {
        showBanner(err.message, 'error');
      }
    });

    document.getElementById('verify-chain-btn').addEventListener('click', async () => {
      try {
        const res = await apiFetch('/api/audit-log/verify');
        showBanner(`Audit chain integrity: ${res.valid ? 'VERIFIED' : 'BROKEN'} (${res.total} entries)`, res.valid ? 'success' : 'error');
      } catch (err) {
        showBanner(err.message, 'error');
      }
    });
  }

  async function init() {
    wireEvents();
    try {
      const boot = await fetch('/api/bootstrap').then((r) => (r.ok ? r.json() : null));
      if (boot && boot.demoApiKey) {
        state.apiKey = boot.demoApiKey;
        document.getElementById('api-key-input').value = boot.demoApiKey;
        connectSse();
        await refreshAll();
      }
    } catch {
      showBanner('Enter an EvidenceForge API key in the sidebar to connect.', 'info');
    }
  }

  document.addEventListener('DOMContentLoaded', init);
})();
