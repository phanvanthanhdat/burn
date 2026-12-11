'use strict';

(function () {
  let apiKey = localStorage.getItem('chaosforge_api_key') || '';
  let sseSource = null;
  let globalKillSwitchActive = false;
  let cachedServices = [];
  let cachedGameDays = [];

  const keyInput = document.getElementById('api-key-input');
  const rolePill = document.getElementById('role-pill');
  const ssePill = document.getElementById('sse-pill');
  const bannerEl = document.getElementById('global-banner');
  const killBanner = document.getElementById('kill-switch-banner');
  const toggleKillBtn = document.getElementById('toggle-kill-btn');
  const sseLogBox = document.getElementById('sse-log-box');

  if (apiKey) {
    keyInput.value = apiKey;
  }

  function showBanner(msg, isError) {
    bannerEl.textContent = msg;
    bannerEl.className = `banner show ${isError ? 'err' : 'ok'}`;
  }

  function appendCell(tr, text, isCode) {
    const td = document.createElement('td');
    if (isCode) {
      const code = document.createElement('code');
      code.textContent = String(text ?? '');
      td.appendChild(code);
    } else {
      td.textContent = String(text ?? '');
    }
    tr.appendChild(td);
    return td;
  }

  function makePill(text, cls) {
    const span = document.createElement('span');
    span.className = `status-pill ${cls || ''}`;
    span.textContent = String(text || '');
    return span;
  }

  function makeBtn(label, cls, handler) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = `btn sm ${cls || 'secondary'}`;
    btn.textContent = label;
    btn.addEventListener('click', handler);
    return btn;
  }

  async function api(method, pathname, body, asText) {
    const headers = {};
    if (apiKey) {
      headers['x-api-key'] = apiKey;
    }
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
    }
    const res = await fetch(pathname, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const raw = await res.text();
    if (asText) {
      if (!res.ok) {
        let msg = `HTTP ${res.status}`;
        try {
          const parsed = JSON.parse(raw);
          msg = parsed.error || msg;
        } catch {
          // ignore
        }
        throw new Error(msg);
      }
      return raw;
    }
    const data = raw ? JSON.parse(raw) : {};
    if (!res.ok) {
      throw new Error(data.error || `Request failed (${res.status})`);
    }
    return data;
  }

  function populateSelect(elId, items, valueFn, labelFn, emptyLabel) {
    const el = document.getElementById(elId);
    if (!el) return;
    el.textContent = '';
    if (emptyLabel) {
      const opt = document.createElement('option');
      opt.value = '';
      opt.textContent = emptyLabel;
      el.appendChild(opt);
    }
    for (const item of items) {
      const opt = document.createElement('option');
      opt.value = valueFn(item);
      opt.textContent = labelFn(item);
      el.appendChild(opt);
    }
  }

  function appendSseLine(line) {
    const existing = sseLogBox.textContent === 'Connect an API key to stream live GameDay, Kill-Switch, and Waiver events.'
      ? []
      : sseLogBox.textContent.split('\n');
    existing.unshift(`[${new Date().toISOString()}] ${line}`);
    sseLogBox.textContent = existing.slice(0, 40).join('\n');
  }

  function connectSse() {
    if (sseSource) {
      sseSource.close();
      sseSource = null;
    }
    if (!apiKey) {
      ssePill.textContent = 'SSE OFF';
      ssePill.className = 'status-pill';
      return;
    }
    sseSource = new EventSource(`/api/v1/events/stream?apiKey=${encodeURIComponent(apiKey)}`);
    sseSource.addEventListener('connected', () => {
      ssePill.textContent = 'SSE LIVE';
      ssePill.className = 'status-pill ok';
      appendSseLine('SSE stream connected');
    });
    const eventNames = [
      'service.registered',
      'freeze_window.created',
      'gameday.created',
      'gameday.started',
      'gameday.telemetry',
      'gameday.aborted',
      'gameday.completed',
      'kill_switch.activated',
      'kill_switch.released',
      'waiver.requested',
      'waiver.decided',
      'action_item.created',
      'action_item.resolved',
      'resilience.sweep',
      'posture.certified',
    ];
    for (const evt of eventNames) {
      sseSource.addEventListener(evt, (e) => {
        appendSseLine(`${evt}: ${e.data}`);
      });
    }
    sseSource.onerror = () => {
      ssePill.textContent = 'SSE RETRY';
      ssePill.className = 'status-pill warn';
    };
  }

  async function loadOverview() {
    const ov = await api('GET', '/api/v1/overview');
    const actor = ov.actor || {};
    rolePill.textContent = `${String(actor.role || 'user').toUpperCase()}`;
    rolePill.className = 'status-pill ok';

    globalKillSwitchActive = Boolean(ov.globalKillSwitchActive);
    if (globalKillSwitchActive) {
      killBanner.classList.remove('hidden');
      document.getElementById('kill-switch-reason-text').textContent =
        ov.workspace && ov.workspace.globalKillSwitchReason
          ? ` (${ov.workspace.globalKillSwitchReason})`
          : '';
      toggleKillBtn.textContent = 'Release Panic Kill-Switch';
      toggleKillBtn.className = 'btn success';
    } else {
      killBanner.classList.add('hidden');
      toggleKillBtn.textContent = 'Engage Panic Kill-Switch';
      toggleKillBtn.className = 'btn danger';
    }

    const m = ov.metrics || {};
    document.getElementById('kpi-score').textContent = `${ov.readinessScore}/100`;
    document.getElementById('kpi-grade').textContent = `Grade ${ov.grade} · ${ov.doraTier || 'DORA'}`;
    document.getElementById('kpi-services').textContent = `${m.compliantServicesCount}/${m.totalServices}`;
    document.getElementById('kpi-services-sub').textContent = `${m.nonCompliantServicesCount} need attention`;
    document.getElementById('kpi-gamedays').textContent = String(m.completedGameDaysCount);
    document.getElementById('kpi-abort-rate').textContent = `Abort rate: ${m.abortRatePct}% (${m.abortedGameDaysCount} aborted)`;
    document.getElementById('kpi-findings').textContent = String(m.openCriticalHighFindingsCount);
    document.getElementById('kpi-waivers').textContent = `Pending waivers: ${m.pendingWaiversCount}`;
    document.getElementById('kpi-certs').textContent = String(m.certificatesIssuedCount);
    const ac = ov.auditChain || {};
    document.getElementById('kpi-audit').textContent = `Audit chain: ${ac.valid ? 'INTACT' : 'BROKEN'} (${ac.total || 0})`;

    const doraBody = document.getElementById('dora-controls-tbody');
    doraBody.textContent = '';
    for (const c of ov.doraControlsStatus || []) {
      const tr = document.createElement('tr');
      appendCell(tr, c.controlId, true);
      appendCell(tr, c.framework, false);
      appendCell(tr, c.title, false);
      const tdSt = document.createElement('td');
      const cls = c.status === 'compliant' ? 'ok' : c.status === 'non_compliant' ? 'danger' : 'warn';
      tdSt.appendChild(makePill(String(c.status).toUpperCase(), cls));
      tr.appendChild(tdSt);
      appendCell(tr, String(c.evidenceCount), false);
      appendCell(tr, c.summary, false);
      doraBody.appendChild(tr);
    }

    const alertsBody = document.getElementById('radar-alerts-tbody');
    alertsBody.textContent = '';
    const alerts = ov.alerts || [];
    if (alerts.length === 0) {
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = 4;
      td.textContent = 'Zero active resilience alerts. All services are within DORA/SOC2 cadence.';
      tr.appendChild(td);
      alertsBody.appendChild(tr);
    } else {
      for (const a of alerts) {
        const tr = document.createElement('tr');
        const tdSev = document.createElement('td');
        tdSev.appendChild(makePill(a.severity.toUpperCase(), a.severity === 'critical' ? 'danger' : 'warn'));
        tr.appendChild(tdSev);
        appendCell(tr, a.code, true);
        appendCell(tr, a.serviceSlug || 'workspace', true);
        appendCell(tr, a.message, false);
        alertsBody.appendChild(tr);
      }
    }
  }

  async function loadTopology() {
    const [svcRes, frzRes] = await Promise.all([
      api('GET', '/api/v1/services'),
      api('GET', '/api/v1/freeze-windows'),
    ]);
    cachedServices = svcRes.services || [];

    for (const selId of ['gd-service', 'act-service', 'gate-service', 'prt-service']) {
      populateSelect(selId, cachedServices, (s) => s.slug, (s) => `${s.slug} (${s.tier} / ${s.environment})`);
    }

    const tbody = document.getElementById('services-tbody');
    tbody.textContent = '';
    for (const s of cachedServices) {
      const tr = document.createElement('tr');
      appendCell(tr, s.slug, true);
      appendCell(tr, s.name, false);
      appendCell(tr, `${s.tier} / ${s.environment}`, false);
      appendCell(tr, (s.dependsOn || []).join(', ') || 'none', true);
      appendCell(tr, `${s.rtoTargetMinutes}m / ${s.rpoTargetMinutes}m`, false);
      appendCell(tr, s.lastGameDayCertId || 'unverified', true);

      const tdAct = document.createElement('td');
      tdAct.appendChild(
        makeBtn('Simulate Blast', 'secondary', async () => {
          try {
            const br = await api('GET', `/api/v1/services/${encodeURIComponent(s.slug)}/blast-radius?injectedPct=100`);
            document.getElementById('blast-radius-output').textContent = JSON.stringify(br.blastRadius || br, null, 2);
          } catch (err) {
            showBanner(err.message, true);
          }
        })
      );
      tr.appendChild(tdAct);
      tbody.appendChild(tr);
    }

    const frzBody = document.getElementById('freezes-tbody');
    frzBody.textContent = '';
    const freezes = frzRes.freezeWindows || [];
    if (freezes.length === 0) {
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = 5;
      td.textContent = 'No operational freeze windows scheduled.';
      tr.appendChild(td);
      frzBody.appendChild(tr);
    } else {
      for (const f of freezes) {
        const tr = document.createElement('tr');
        appendCell(tr, f.name, false);
        appendCell(tr, f.environment, true);
        appendCell(tr, f.startsAt, true);
        appendCell(tr, f.endsAt, true);
        appendCell(tr, f.reason, false);
        frzBody.appendChild(tr);
      }
    }
  }

  async function loadGameDays() {
    const [gdRes, scnRes] = await Promise.all([
      api('GET', '/api/v1/gamedays'),
      api('GET', '/api/v1/scenarios'),
    ]);
    cachedGameDays = gdRes.gameDays || [];
    const scenarios = scnRes.scenarios || [];

    populateSelect('gd-scenario', scenarios, (s) => s.id, (s) => `${s.code} — ${s.name}`, '-- Custom Fault Scenario --');
    populateSelect('wav-gd-select', cachedGameDays, (g) => g.id, (g) => `${g.referenceCode} (${g.serviceSlug} - ${g.status})`);
    populateSelect(
      'tel-gd-id',
      cachedGameDays.filter((g) => g.status === 'running' || g.status === 'scheduled'),
      (g) => g.id,
      (g) => `${g.referenceCode} (${g.serviceSlug} - ${g.status})`
    );

    const tbody = document.getElementById('gamedays-tbody');
    tbody.textContent = '';
    for (const gd of cachedGameDays) {
      const tr = document.createElement('tr');
      appendCell(tr, gd.referenceCode, true);
      appendCell(tr, `${gd.serviceSlug}: ${gd.title}`, false);
      const blast = gd.blastRadius || {};
      appendCell(
        tr,
        `${blast.effectiveBlastRadiusPct ?? 0}% (${blast.riskLevel || 'LOW'})${gd.requiresDualControlWaiver ? ' · SoD Req' : ''}`,
        false
      );
      const tdSt = document.createElement('td');
      const cls = gd.status === 'completed' ? 'ok' : gd.status === 'aborted' ? 'danger' : gd.status === 'running' ? 'info' : 'warn';
      tdSt.appendChild(makePill(gd.status.toUpperCase(), cls));
      tr.appendChild(tdSt);
      appendCell(tr, `${gd.mttdSeconds ?? '-'}s / ${gd.mttrSeconds ?? '-'}s`, false);
      appendCell(tr, gd.completionCertId || gd.abortCertId || 'pending', true);

      const tdAct = document.createElement('td');
      const stack = document.createElement('div');
      stack.className = 'action-stack';
      stack.appendChild(
        makeBtn('Pre-Flight', 'secondary', async () => {
          try {
            const res = await api('POST', `/api/v1/gamedays/${encodeURIComponent(gd.id)}/preflight`, {});
            document.getElementById('gameday-detail-output').textContent = JSON.stringify(res, null, 2);
          } catch (err) {
            showBanner(err.message, true);
          }
        })
      );
      if (gd.status === 'scheduled') {
        stack.appendChild(
          makeBtn('Start', 'indigo', async () => {
            try {
              const res = await api('POST', `/api/v1/gamedays/${encodeURIComponent(gd.id)}/start`, {});
              document.getElementById('gameday-detail-output').textContent = JSON.stringify(res, null, 2);
              showBanner(`GameDay ${gd.referenceCode} started.`, false);
              await refreshAll();
            } catch (err) {
              showBanner(err.message, true);
            }
          })
        );
      }
      if (gd.status === 'running') {
        stack.appendChild(
          makeBtn('Complete', 'success', async () => {
            try {
              const res = await api('POST', `/api/v1/gamedays/${encodeURIComponent(gd.id)}/complete`, {
                mttdSeconds: 35,
                mttrSeconds: 120,
                steadyStateRecovered: true,
                rollbackVerified: true,
                summary: 'Completed via Command Studio with verified steady-state recovery.',
              });
              document.getElementById('gameday-detail-output').textContent = JSON.stringify(res, null, 2);
              showBanner(`GameDay ${gd.referenceCode} sealed (${res.certificate.certId}).`, false);
              await refreshAll();
            } catch (err) {
              showBanner(err.message, true);
            }
          })
        );
        stack.appendChild(
          makeBtn('Abort', 'danger', async () => {
            try {
              const res = await api('POST', `/api/v1/gamedays/${encodeURIComponent(gd.id)}/abort`, {
                reason: 'Manual operator kill-switch triggered from Command Studio',
              });
              document.getElementById('gameday-detail-output').textContent = JSON.stringify(res, null, 2);
              showBanner(`GameDay ${gd.referenceCode} aborted (${res.certificate.certId}).`, false);
              await refreshAll();
            } catch (err) {
              showBanner(err.message, true);
            }
          })
        );
      }
      stack.appendChild(
        makeBtn('YAML', 'secondary', async () => {
          try {
            const yaml = await api('GET', `/api/v1/gamedays/${encodeURIComponent(gd.id)}/runbook.yaml`, undefined, true);
            document.getElementById('gameday-detail-output').textContent = yaml;
          } catch (err) {
            showBanner(err.message, true);
          }
        })
      );
      stack.appendChild(
        makeBtn('A4 Report', 'secondary', () => {
          window.open(`/api/v1/gamedays/${encodeURIComponent(gd.id)}/report.html?apiKey=${encodeURIComponent(apiKey)}`, '_blank', 'noopener');
        })
      );
      tdAct.appendChild(stack);
      tr.appendChild(tdAct);
      tbody.appendChild(tr);
    }
  }

  async function loadGovernance() {
    const [wavRes, actRes] = await Promise.all([
      api('GET', '/api/v1/waivers'),
      api('GET', '/api/v1/action-items'),
    ]);

    const wBody = document.getElementById('waivers-tbody');
    wBody.textContent = '';
    for (const w of wavRes.waivers || []) {
      const tr = document.createElement('tr');
      appendCell(tr, w.id, true);
      appendCell(tr, w.referenceCode || w.gameDayId, true);
      appendCell(tr, w.serviceSlug, true);
      appendCell(tr, w.requestedByEmail, false);
      const tdSt = document.createElement('td');
      tdSt.appendChild(makePill(w.status.toUpperCase(), w.status === 'approved' ? 'ok' : w.status === 'rejected' ? 'danger' : 'warn'));
      tr.appendChild(tdSt);
      appendCell(tr, w.certId || 'pending', true);

      const tdAct = document.createElement('td');
      if (w.status === 'pending') {
        const stack = document.createElement('div');
        stack.className = 'action-stack';
        stack.appendChild(
          makeBtn('Approve', 'success', async () => {
            try {
              await api('POST', `/api/v1/waivers/${encodeURIComponent(w.id)}/decide`, {
                decision: 'approved',
                decisionNotes: 'Independent Dual-Control approval granted via Studio.',
              });
              showBanner(`Waiver ${w.id} approved and sealed (CFWA1).`, false);
              await refreshAll();
            } catch (err) {
              showBanner(err.message, true);
            }
          })
        );
        stack.appendChild(
          makeBtn('Reject', 'danger', async () => {
            try {
              await api('POST', `/api/v1/waivers/${encodeURIComponent(w.id)}/decide`, {
                decision: 'rejected',
                decisionNotes: 'Blast-radius waiver rejected during review.',
              });
              showBanner(`Waiver ${w.id} rejected.`, false);
              await refreshAll();
            } catch (err) {
              showBanner(err.message, true);
            }
          })
        );
        tdAct.appendChild(stack);
      } else {
        tdAct.textContent = w.decidedByEmail || 'decided';
      }
      tr.appendChild(tdAct);
      wBody.appendChild(tr);
    }

    const fBody = document.getElementById('findings-tbody');
    fBody.textContent = '';
    for (const item of actRes.actionItems || []) {
      const tr = document.createElement('tr');
      appendCell(tr, item.id, true);
      appendCell(tr, item.serviceSlug || 'workspace', true);
      const tdSev = document.createElement('td');
      tdSev.appendChild(makePill(item.severity.toUpperCase(), item.severity === 'critical' || item.severity === 'high' ? 'danger' : 'warn'));
      tr.appendChild(tdSev);
      const tdSt = document.createElement('td');
      tdSt.appendChild(makePill(item.status.toUpperCase(), item.status === 'resolved' ? 'ok' : 'warn'));
      tr.appendChild(tdSt);
      appendCell(tr, item.title, false);
      const tdAct = document.createElement('td');
      if (item.status === 'open') {
        tdAct.appendChild(
          makeBtn('Resolve', 'success', async () => {
            try {
              await api('POST', `/api/v1/action-items/${encodeURIComponent(item.id)}/resolve`, {
                remediationNotes: 'Verified remediation in Command Studio.',
              });
              showBanner(`Finding ${item.id} resolved.`, false);
              await refreshAll();
            } catch (err) {
              showBanner(err.message, true);
            }
          })
        );
      } else {
        tdAct.textContent = item.resolvedBy || 'resolved';
      }
      tr.appendChild(tdAct);
      fBody.appendChild(tr);
    }
  }

  async function loadVaultAndCerts() {
    const certsRes = await api('GET', '/api/v1/certificates');
    const cBody = document.getElementById('certs-tbody');
    cBody.textContent = '';
    for (const c of certsRes.certificates || []) {
      const tr = document.createElement('tr');
      appendCell(tr, c.certId, true);
      appendCell(tr, c.typ, true);
      appendCell(tr, c.kid, true);
      appendCell(tr, c.issuedAt, true);
      const tdAct = document.createElement('td');
      tdAct.appendChild(
        makeBtn('Verify', 'indigo', async () => {
          try {
            const res = await api('POST', '/api/v1/certificates/verify', { token: c.token, expectedTyp: c.typ });
            document.getElementById('cert-verify-output').textContent = JSON.stringify(res, null, 2);
          } catch (err) {
            showBanner(err.message, true);
          }
        })
      );
      tr.appendChild(tdAct);
      cBody.appendChild(tr);
    }

    const vBody = document.getElementById('vault-tbody');
    vBody.textContent = '';
    try {
      const vRes = await api('GET', '/api/v1/vault/documents');
      for (const doc of vRes.documents || []) {
        const tr = document.createElement('tr');
        appendCell(tr, doc.id, true);
        appendCell(tr, doc.title, false);
        appendCell(tr, doc.scopeRef, true);
        appendCell(tr, doc.keyId, true);
        appendCell(tr, String(doc.contentSha256 || '').slice(0, 16) + '...', true);
        const tdAct = document.createElement('td');
        tdAct.appendChild(
          makeBtn('Decrypt', 'secondary', async () => {
            try {
              const dec = await api('POST', `/api/v1/vault/documents/${encodeURIComponent(doc.id)}/decrypt`, {});
              document.getElementById('vault-decrypt-output').textContent = JSON.stringify(dec.document, null, 2);
            } catch (err) {
              showBanner(err.message, true);
            }
          })
        );
        tr.appendChild(tdAct);
        vBody.appendChild(tr);
      }
    } catch {
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = 6;
      td.textContent = 'Vault documents require admin, sre_lead, security_lead, or auditor role.';
      tr.appendChild(td);
      vBody.appendChild(tr);
    }
  }

  async function loadPortals() {
    document.getElementById('widget-snippet-box').textContent =
      `<script src="${window.location.origin}/widget.js" data-host="${window.location.origin}"></script>`;

    const pBody = document.getElementById('portals-tbody');
    pBody.textContent = '';
    try {
      const res = await api('GET', '/api/v1/portals');
      for (const p of res.portals || []) {
        const tr = document.createElement('tr');
        appendCell(tr, p.id, true);
        appendCell(tr, p.serviceSlug, true);
        appendCell(tr, p.auditorEmail, false);
        const tdSt = document.createElement('td');
        tdSt.appendChild(makePill(p.revoked ? 'REVOKED' : 'ACTIVE', p.revoked ? 'danger' : 'ok'));
        tr.appendChild(tdSt);
        appendCell(tr, p.expiresAt, true);
        const tdAct = document.createElement('td');
        if (!p.revoked) {
          tdAct.appendChild(
            makeBtn('Revoke JTI', 'danger', async () => {
              try {
                await api('POST', `/api/v1/portals/${encodeURIComponent(p.id)}/revoke`, { reason: 'Revoked from Studio' });
                showBanner(`Portal ${p.id} revoked immediately.`, false);
                await loadPortals();
              } catch (err) {
                showBanner(err.message, true);
              }
            })
          );
        } else {
          tdAct.textContent = 'revoked';
        }
        tr.appendChild(tdAct);
        pBody.appendChild(tr);
      }
    } catch {
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = 6;
      td.textContent = 'Auditor portal listing requires admin, sre_lead, security_lead, or auditor role.';
      tr.appendChild(td);
      pBody.appendChild(tr);
    }
  }

  async function loadIntegrations() {
    const kBody = document.getElementById('keys-tbody');
    kBody.textContent = '';
    try {
      const kRes = await api('GET', '/api/v1/api-keys');
      for (const k of kRes.apiKeys || []) {
        const tr = document.createElement('tr');
        appendCell(tr, k.name, false);
        appendCell(tr, k.role, true);
        appendCell(tr, k.keyPreview, true);
        appendCell(tr, (k.allowedServiceSlugs || []).join(', ') || 'ALL', true);
        kBody.appendChild(tr);
      }
    } catch {
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = 4;
      td.textContent = 'API key inventory requires admin, sre_lead, or security_lead role.';
      tr.appendChild(td);
      kBody.appendChild(tr);
    }

    const wBody = document.getElementById('webhooks-tbody');
    wBody.textContent = '';
    try {
      const wRes = await api('GET', '/api/v1/webhooks');
      for (const wh of wRes.webhooks || []) {
        const tr = document.createElement('tr');
        appendCell(tr, wh.name, false);
        appendCell(tr, wh.url, true);
        appendCell(tr, wh.secretPreview || 'configured', true);
        appendCell(tr, wh.lastStatus || 'idle', false);
        const tdAct = document.createElement('td');
        const stack = document.createElement('div');
        stack.className = 'action-stack';
        stack.appendChild(
          makeBtn('Rotate Secret', 'secondary', async () => {
            try {
              await api('POST', `/api/v1/webhooks/${encodeURIComponent(wh.id)}/rotate-secret`, {});
              showBanner(`Webhook ${wh.name} rotated to dual-secret mode.`, false);
              await loadIntegrations();
            } catch (err) {
              showBanner(err.message, true);
            }
          })
        );
        stack.appendChild(
          makeBtn('Send Test', 'indigo', async () => {
            try {
              const res = await api('POST', `/api/v1/webhooks/${encodeURIComponent(wh.id)}/test`, {});
              showBanner(`Webhook test status: ${res.delivery.status}`, res.delivery.status !== 'delivered');
              await loadIntegrations();
            } catch (err) {
              showBanner(err.message, true);
            }
          })
        );
        tdAct.appendChild(stack);
        tr.appendChild(tdAct);
        wBody.appendChild(tr);
      }
    } catch {
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = 5;
      td.textContent = 'Webhook inventory requires admin, sre_lead, or security_lead role.';
      tr.appendChild(td);
      wBody.appendChild(tr);
    }
  }

  async function refreshAll() {
    if (!apiKey) return;
    await loadOverview();
    await loadTopology();
    await loadGameDays();
    await loadGovernance();
    await loadVaultAndCerts();
    await loadPortals();
    await loadIntegrations();
  }

  // Navigation switching
  for (const btn of document.querySelectorAll('.nav-btn')) {
    btn.addEventListener('click', () => {
      const target = btn.getAttribute('data-view');
      for (const b of document.querySelectorAll('.nav-btn')) b.classList.remove('active');
      for (const v of document.querySelectorAll('.view')) v.classList.remove('active');
      btn.classList.add('active');
      const sec = document.getElementById(`view-${target}`);
      if (sec) sec.classList.add('active');
    });
  }

  document.getElementById('connect-btn').addEventListener('click', async () => {
    apiKey = keyInput.value.trim();
    localStorage.setItem('chaosforge_api_key', apiKey);
    try {
      await refreshAll();
      connectSse();
      showBanner('Connected to ChaosForge Command Studio.', false);
    } catch (err) {
      rolePill.textContent = 'ERROR';
      rolePill.className = 'status-pill danger';
      showBanner(err.message, true);
    }
  });

  document.getElementById('run-sweep-btn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/v1/sweep', {});
      showBanner(`Resilience sweep completed: ${res.newAlerts.length} new alert(s), ${res.suppressedCount} suppressed by 24h cooldown.`, false);
      await loadOverview();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('certify-posture-btn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/v1/posture/certify', {});
      showBanner(`Workspace posture sealed with Ed25519 CFPS1 (${res.certificate.certId}).`, false);
      await refreshAll();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  async function toggleKillSwitch(forceAction) {
    try {
      const action = forceAction || (globalKillSwitchActive ? 'release' : 'activate');
      const res = await api('POST', '/api/v1/kill-switch', {
        action,
        reason: action === 'activate' ? 'Manual panic kill-switch engaged via Studio' : 'Released via Studio',
      });
      showBanner(
        res.globalKillSwitchActive
          ? `Global Kill-Switch ACTIVATED (${(res.abortedGameDays || []).length} running GameDays aborted).`
          : 'Global Kill-Switch RELEASED.',
        false
      );
      await refreshAll();
    } catch (err) {
      showBanner(err.message, true);
    }
  }

  toggleKillBtn.addEventListener('click', () => toggleKillSwitch());
  document.getElementById('release-kill-banner-btn').addEventListener('click', () => toggleKillSwitch('release'));

  document.getElementById('refresh-topology-btn').addEventListener('click', () => loadTopology().catch((e) => showBanner(e.message, true)));
  document.getElementById('refresh-gamedays-btn').addEventListener('click', () => loadGameDays().catch((e) => showBanner(e.message, true)));
  document.getElementById('refresh-governance-btn').addEventListener('click', () => loadGovernance().catch((e) => showBanner(e.message, true)));
  document.getElementById('refresh-portals-btn').addEventListener('click', () => loadPortals().catch((e) => showBanner(e.message, true)));
  document.getElementById('refresh-integrations-btn').addEventListener('click', () => loadIntegrations().catch((e) => showBanner(e.message, true)));

  document.getElementById('register-service-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const deps = document.getElementById('svc-deps').value.split(',').map((s) => s.trim()).filter(Boolean);
      const res = await api('POST', '/api/v1/services', {
        name: document.getElementById('svc-name').value.trim(),
        slug: document.getElementById('svc-slug').value.trim() || undefined,
        tier: document.getElementById('svc-tier').value,
        environment: document.getElementById('svc-env').value,
        ownerTeam: document.getElementById('svc-team').value.trim(),
        dependsOn: deps,
        rtoTargetMinutes: Number(document.getElementById('svc-rto').value),
        rpoTargetMinutes: Number(document.getElementById('svc-rpo').value),
      });
      showBanner(`Registered service "${res.service.slug}".`, false);
      e.target.reset();
      await refreshAll();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('create-freeze-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const res = await api('POST', '/api/v1/freeze-windows', {
        name: document.getElementById('frz-name').value.trim(),
        environment: document.getElementById('frz-env').value,
        startsAt: document.getElementById('frz-start').value.trim(),
        endsAt: document.getElementById('frz-end').value.trim(),
        reason: document.getElementById('frz-reason').value.trim(),
      });
      showBanner(`Freeze window "${res.freezeWindow.name}" created.`, false);
      await loadTopology();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('create-gameday-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const res = await api('POST', '/api/v1/gamedays', {
        serviceSlug: document.getElementById('gd-service').value,
        scenarioId: document.getElementById('gd-scenario').value || undefined,
        title: document.getElementById('gd-title').value.trim(),
        faultType: document.getElementById('gd-fault').value,
        injectedPct: Number(document.getElementById('gd-pct').value),
        steadyStateHypothesis: document.getElementById('gd-hypothesis').value.trim(),
        rollbackRunbook: document.getElementById('gd-rollback').value.trim(),
        guardrails: {
          maxErrorRatePct: Number(document.getElementById('gd-max-err').value),
          maxP99LatencyMs: Number(document.getElementById('gd-max-p99').value),
          minAvailabilityPct: Number(document.getElementById('gd-min-avail').value),
        },
      });
      showBanner(`Scheduled GameDay ${res.gameDay.referenceCode}.`, false);
      await refreshAll();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('ingest-telemetry-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const gdId = document.getElementById('tel-gd-id').value;
      const res = await api('POST', `/api/v1/gamedays/${encodeURIComponent(gdId)}/telemetry`, {
        phase: document.getElementById('tel-phase').value,
        errorRatePct: Number(document.getElementById('tel-err').value),
        p99LatencyMs: Number(document.getElementById('tel-p99').value),
        availabilityPct: Number(document.getElementById('tel-avail').value),
        note: document.getElementById('tel-note').value.trim(),
      });
      document.getElementById('gameday-detail-output').textContent = JSON.stringify(res, null, 2);
      showBanner(
        res.autoAborted
          ? `AUTO-ABORTED on guardrail breach (${res.breachedGuardrails.join(', ')})!`
          : 'Telemetry sample recorded within guardrails.',
        res.autoAborted
      );
      await refreshAll();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('request-waiver-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const res = await api('POST', '/api/v1/waivers', {
        gameDayId: document.getElementById('wav-gd-select').value,
        ttlHours: Number(document.getElementById('wav-ttl').value),
        justification: document.getElementById('wav-just').value.trim(),
      });
      showBanner(`Waiver ${res.waiver.id} requested. Independent approval required.`, false);
      await refreshAll();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('create-finding-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const res = await api('POST', '/api/v1/action-items', {
        serviceSlug: document.getElementById('act-service').value,
        severity: document.getElementById('act-severity').value,
        title: document.getElementById('act-title').value.trim(),
        description: document.getElementById('act-desc').value.trim(),
      });
      showBanner(`Resilience finding ${res.actionItem.id} created.`, false);
      await refreshAll();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('eval-gate-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const maxAgeVal = document.getElementById('gate-age').value.trim();
      const res = await api('POST', '/api/v1/gates/resilience', {
        serviceSlug: document.getElementById('gate-service').value,
        ...(maxAgeVal ? { maxAgeDays: Number(maxAgeVal) } : {}),
      });
      document.getElementById('gate-result-output').textContent = JSON.stringify(res, null, 2);
      showBanner(`Resilience Gate for ${res.serviceSlug}: ${res.decision}`, res.decision !== 'PASS');
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('store-vault-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const res = await api('POST', '/api/v1/vault/documents', {
        title: document.getElementById('vlt-title').value.trim(),
        docType: document.getElementById('vlt-type').value.trim(),
        scopeRef: document.getElementById('vlt-scope').value.trim(),
        content: document.getElementById('vlt-content').value,
      });
      showBanner(`Stored encrypted vault artifact ${res.document.id}.`, false);
      await loadVaultAndCerts();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('rotate-vault-key-btn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/v1/vault/rotate-key', {});
      showBanner(`Vault KEK rotated to ${res.activeKeyId} (${res.reencryptedCount} document(s) re-wrapped).`, false);
      await loadVaultAndCerts();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('rotate-signing-key-btn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/v1/keys/rotate-signing', {});
      showBanner(`Ed25519 JWKS rotated to ${res.activeKid} (previous ${res.previousKid} retained).`, false);
      await loadVaultAndCerts();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('create-portal-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const res = await api('POST', '/api/v1/portals', {
        serviceSlug: document.getElementById('prt-service').value,
        auditorEmail: document.getElementById('prt-email').value.trim(),
        label: document.getElementById('prt-label').value.trim(),
        pin: document.getElementById('prt-pin').value.trim() || undefined,
      });
      document.getElementById('portal-created-output').textContent =
        `URL: ${window.location.origin}${res.portalUrl}\nPIN: ${res.pin}\nPortal ID: ${res.portal.id}`;
      showBanner(`Auditor portal ${res.portal.id} generated.`, false);
      await loadPortals();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('create-key-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const scopes = document.getElementById('key-scopes').value.split(',').map((s) => s.trim()).filter(Boolean);
      const res = await api('POST', '/api/v1/api-keys', {
        name: document.getElementById('key-name').value.trim(),
        role: document.getElementById('key-role').value,
        email: document.getElementById('key-email').value.trim(),
        allowedServiceSlugs: scopes,
      });
      document.getElementById('key-created-output').textContent = `Raw API Key (copy now): ${res.rawKey}`;
      showBanner(`Issued API key ${res.apiKey.name}.`, false);
      await loadIntegrations();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('create-webhook-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const events = document.getElementById('wh-events').value.split(',').map((s) => s.trim()).filter(Boolean);
      const res = await api('POST', '/api/v1/webhooks', {
        name: document.getElementById('wh-name').value.trim(),
        url: document.getElementById('wh-url').value.trim(),
        events,
      });
      showBanner(`Webhook "${res.webhook.name}" registered.`, false);
      await loadIntegrations();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  for (const btn of document.querySelectorAll('[data-export]')) {
    btn.addEventListener('click', () => {
      const kind = btn.getAttribute('data-export');
      window.open(`/api/v1/exports/${encodeURIComponent(kind)}.csv?apiKey=${encodeURIComponent(apiKey)}`, '_blank', 'noopener');
    });
  }

  document.getElementById('open-resilience-pack-btn').addEventListener('click', () => {
    window.open(`/api/v1/exports/resilience-pack.html?apiKey=${encodeURIComponent(apiKey)}`, '_blank', 'noopener');
  });

  if (apiKey) {
    refreshAll()
      .then(() => connectSse())
      .catch(() => {
        rolePill.textContent = 'KEY REQUIRED';
      });
  }
})();
