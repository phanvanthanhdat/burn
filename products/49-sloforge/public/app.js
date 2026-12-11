'use strict';

(() => {
  const state = {
    apiKey: localStorage.getItem('sloforge_api_key') || '',
    actorEmail: localStorage.getItem('sloforge_actor_email') || 'sre-lead@apexcloud.io',
    sse: null,
    services: [],
    slos: [],
    contracts: []
  };

  const els = {
    apiKeyInput: document.getElementById('apiKeyInput'),
    actorEmailInput: document.getElementById('actorEmailInput'),
    connectBtn: document.getElementById('connectBtn'),
    connStatus: document.getElementById('connStatus'),
    sseStatus: document.getElementById('sseStatus'),
    toast: document.getElementById('toastBanner'),
    workspaceHeading: document.getElementById('workspaceHeading'),
    sseFeedList: document.getElementById('sseFeedList')
  };

  if (els.apiKeyInput && state.apiKey) els.apiKeyInput.value = state.apiKey;
  if (els.actorEmailInput && state.actorEmail) els.actorEmailInput.value = state.actorEmail;

  function showToast(msg, isError = false) {
    if (!els.toast) return;
    els.toast.textContent = msg;
    els.toast.classList.remove('hidden', 'error');
    if (isError) els.toast.classList.add('error');
    clearTimeout(showToast._timer);
    showToast._timer = setTimeout(() => els.toast.classList.add('hidden'), 5000);
  }

  function formatUsd(cents) {
    return `$${(Number(cents || 0) / 100).toLocaleString('en-US', {
      minimumFractionDigits: 2,
      maximumFractionDigits: 2
    })}`;
  }

  function statusPillClass(status) {
    const s = String(status || '').toUpperCase();
    if (['HEALTHY', 'COMPLIANT', 'APPROVED', 'ALLOW', 'ALLOW_WITH_WAIVER', 'ALLOW_RELIABILITY_FIX', 'RESOLVED'].includes(s)) {
      return 'status-pill status-ok';
    }
    if (['WARNING', 'NEAR_BREACH', 'PENDING', 'ACKNOWLEDGED'].includes(s)) {
      return 'status-pill status-warn';
    }
    if (['BURNING', 'EXHAUSTED', 'BREACHED', 'BLOCK', 'FIRING', 'CRITICAL', 'HIGH', 'REJECTED', 'REVOKED'].includes(s)) {
      return 'status-pill status-danger';
    }
    return 'status-pill status-muted';
  }

  function createEl(tag, className, text) {
    const el = document.createElement(tag);
    if (className) el.className = className;
    if (text !== undefined && text !== null) el.textContent = String(text);
    return el;
  }

  async function api(pathname, options = {}) {
    const headers = {
      'Content-Type': 'application/json',
      'X-API-Key': state.apiKey,
      'X-Actor-Email': state.actorEmail,
      ...(options.headers || {})
    };
    const res = await fetch(pathname, { ...options, headers });
    const text = await res.text();
    let data = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch {
      data = { raw: text };
    }
    if (!res.ok) {
      const err = new Error(data.error || `HTTP ${res.status}`);
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  function updateExportLinks() {
    const q = `?api_key=${encodeURIComponent(state.apiKey)}`;
    const linkMap = [
      ['downloadPackLink', '/api/v1/exports/reliability-pack.html'],
      ['csvSlosLink', '/api/v1/exports/slos.csv'],
      ['csvSlasLink', '/api/v1/exports/sla-contracts.csv'],
      ['csvAuditLink', '/api/v1/exports/audit-log.csv']
    ];
    for (const [id, base] of linkMap) {
      const el = document.getElementById(id);
      if (el) el.setAttribute('href', `${base}${q}`);
    }
  }

  function populateSelect(selectId, items, labelFn, valueFn) {
    const sel = document.getElementById(selectId);
    if (!sel) return;
    const prev = sel.value;
    sel.textContent = '';
    for (const item of items) {
      const opt = document.createElement('option');
      opt.value = valueFn(item);
      opt.textContent = labelFn(item);
      sel.appendChild(opt);
    }
    if (prev && items.some((i) => valueFn(i) === prev)) {
      sel.value = prev;
    }
  }

  function appendFeed(eventName, detail) {
    if (!els.sseFeedList) return;
    const li = createEl('li', 'feed-item', `[${new Date().toLocaleTimeString()}] ${eventName}: ${JSON.stringify(detail)}`);
    els.sseFeedList.prepend(li);
    while (els.sseFeedList.children.length > 25) {
      els.sseFeedList.removeChild(els.sseFeedList.lastChild);
    }
  }

  function connectSse() {
    if (state.sse) {
      state.sse.close();
      state.sse = null;
    }
    if (!state.apiKey) return;
    const es = new EventSource(`/api/v1/events/stream?api_key=${encodeURIComponent(state.apiKey)}`);
    state.sse = es;
    const events = [
      'connected',
      'service.created',
      'service.freeze_changed',
      'slo.created',
      'sli.ingested',
      'slo.baseline_reset',
      'alert.acknowledged',
      'alert.resolved',
      'gate.evaluated',
      'waiver.requested',
      'waiver.approved',
      'radar.swept',
      'cert.issued'
    ];
    for (const ev of events) {
      es.addEventListener(ev, (msg) => {
        if (els.sseStatus) els.sseStatus.textContent = 'SSE: Live';
        try {
          appendFeed(ev, JSON.parse(msg.data));
        } catch {
          appendFeed(ev, msg.data);
        }
        if (ev !== 'connected') {
          loadAll().catch(() => {});
        }
      });
    }
    es.onerror = () => {
      if (els.sseStatus) els.sseStatus.textContent = 'SSE: Reconnecting...';
    };
  }

  async function loadAll() {
    if (!state.apiKey) return;
    updateExportLinks();

    const [dash, svcs, slosRes, alertsRes, maintRes, waiversRes, slasRes, portalsRes, vaultRes, webhooksRes, auditRes, jwksRes] =
      await Promise.all([
        api('/api/v1/dashboard'),
        api('/api/v1/services'),
        api('/api/v1/slos'),
        api('/api/v1/alerts'),
        api('/api/v1/maintenance'),
        api('/api/v1/waivers'),
        api('/api/v1/sla-contracts'),
        api('/api/v1/portals'),
        api('/api/v1/vault/documents'),
        api('/api/v1/webhooks'),
        api('/api/v1/audit/log?limit=60'),
        fetch('/.well-known/sloforge-keys.json').then((r) => r.json())
      ]);

    state.services = svcs.services || [];
    state.slos = slosRes.slos || [];
    state.contracts = slasRes.contracts || [];

    if (els.connStatus) {
      els.connStatus.textContent = 'Connected';
      els.connStatus.className = 'status-pill status-ok';
    }
    if (els.workspaceHeading) els.workspaceHeading.textContent = dash.workspace.name;

    // KPIs
    const k = dash.kpis;
    document.getElementById('kpiTotalSlos').textContent = k.totalSlos;
    document.getElementById('kpiHealthyMeta').textContent = `${k.healthySlos} healthy / ${k.warningSlos} warning`;
    document.getElementById('kpiExhausted').textContent = k.exhaustedSlos;
    document.getElementById('kpiBurningMeta').textContent = `${k.burningSlos} actively burning`;
    document.getElementById('kpiAlerts').textContent = k.activeBurnAlerts;
    document.getElementById('kpiCriticalAlertsMeta').textContent = `${k.criticalBurnAlerts} CRITICAL page`;
    document.getElementById('kpiFrozen').textContent = k.frozenServicesCount;
    document.getElementById('kpiFrozenList').textContent =
      k.frozenServiceSlugs.length > 0 ? k.frozenServiceSlugs.join(', ') : 'All deployable';
    document.getElementById('kpiExposure').textContent = formatUsd(k.totalCreditExposureCents);
    document.getElementById('kpiBreachedSlaMeta').textContent = `${k.breachedSlaContracts} breached / ${k.nearBreachSlaContracts} near`;
    document.getElementById('kpiAudit').textContent = k.auditChainValid ? 'INTACT' : 'BROKEN';
    document.getElementById('kpiWaiversMeta').textContent = `${k.pendingWaivers} pending waivers`;

    // Dropdowns
    for (const selId of ['sloServiceSelect', 'maintServiceSelect', 'gateServiceSelect', 'waiverServiceSelect', 'vaultServiceSelect']) {
      populateSelect(selId, state.services, (s) => `${s.slug} (${s.tier})`, (s) => s.slug);
    }
    populateSelect('ingestSloSelect', state.slos, (s) => `${s.serviceSlug} — ${s.name}`, (s) => s.id);
    populateSelect('slaSloSelect', state.slos, (s) => `${s.serviceSlug} — ${s.name}`, (s) => s.id);
    populateSelect('portalContractSelect', state.contracts, (c) => c.customerName, (c) => c.id);

    renderOverviewSlos(dash.slos || []);
    renderSloCards(state.slos);
    renderAlerts(alertsRes.alerts || []);
    renderMaintenance(maintRes.maintenanceWindows || []);
    renderWaivers(waiversRes.waivers || []);
    renderSlaContracts(state.contracts);
    renderPortals(portalsRes.portals || []);
    renderVault(vaultRes.documents || []);
    renderWebhooks(webhooksRes.webhooks || []);
    renderAudit(auditRes.entries || []);
    document.getElementById('jwksPre').textContent = JSON.stringify(jwksRes, null, 2);
  }

  function renderOverviewSlos(evals) {
    const tbody = document.getElementById('overviewSloTbody');
    tbody.textContent = '';
    for (const ev of evals) {
      const tr = document.createElement('tr');
      tr.appendChild(createEl('td', 'mono', ev.serviceSlug));
      tr.appendChild(createEl('td', '', ev.name));
      tr.appendChild(createEl('td', 'mono', `${ev.targetPercent}% (${ev.windowDays}d)`));
      tr.appendChild(createEl('td', 'mono', `${ev.budget.currentSliPercent}%`));

      const meterTd = document.createElement('td');
      const prog = document.createElement('progress');
      prog.className = 'budget-meter';
      prog.max = 100;
      prog.value = ev.budget.budgetRemainingPercent;
      meterTd.appendChild(prog);
      meterTd.appendChild(createEl('span', 'mono', ` ${ev.budget.budgetRemainingPercent}%`));
      tr.appendChild(meterTd);

      tr.appendChild(createEl('td', 'mono', `${ev.budget.currentBurnRate}x`));
      tr.appendChild(
        createEl('td', 'mono', ev.budget.timeToExhaustionHours !== null ? `${ev.budget.timeToExhaustionHours}h` : 'Safe')
      );
      const stTd = document.createElement('td');
      stTd.appendChild(createEl('span', statusPillClass(ev.budget.status), ev.budget.status));
      tr.appendChild(stTd);
      tbody.appendChild(tr);
    }
  }

  function renderSloCards(slos) {
    const container = document.getElementById('sloCardsContainer');
    container.textContent = '';
    for (const slo of slos) {
      const ev = slo.evaluation;
      const card = createEl('div', 'slo-card');
      const head = createEl('div', 'card-header');
      head.appendChild(createEl('strong', '', `${slo.serviceSlug} / ${slo.name}`));
      head.appendChild(createEl('span', statusPillClass(ev.budget.status), ev.budget.status));
      card.appendChild(head);

      card.appendChild(
        createEl(
          'div',
          'mono',
          `SLI: ${ev.budget.currentSliPercent}% | Target: ${slo.targetPercent}% | Budget Left: ${ev.budget.budgetRemainingPercent}% (${ev.budget.budgetMinutesRemaining}m)`
        )
      );

      const tierGrid = createEl('div', 'tier-list');
      for (const t of ev.mwmbr.tiers) {
        const chip = createEl('div', t.firing ? 'tier-chip firing' : 'tier-chip');
        chip.textContent = `${t.severity} ${t.longWindowMinutes}m/${t.shortWindowMinutes}m (${t.burnRateThreshold}x): L=${t.longBurnRate}x S=${t.shortBurnRate}x`;
        tierGrid.appendChild(chip);
      }
      card.appendChild(tierGrid);

      const actions = createEl('div', 'btn-row');
      const openSloBtn = createEl('a', 'btn btn-sm btn-secondary', 'OpenSLO YAML');
      openSloBtn.href = `/api/v1/slos/${slo.id}/openslo?api_key=${encodeURIComponent(state.apiKey)}`;
      openSloBtn.target = '_blank';
      actions.appendChild(openSloBtn);

      const promBtn = createEl('a', 'btn btn-sm btn-secondary', 'Prometheus Rules');
      promBtn.href = `/api/v1/slos/${slo.id}/prometheus-rules?api_key=${encodeURIComponent(state.apiKey)}`;
      promBtn.target = '_blank';
      actions.appendChild(promBtn);

      const resetBtn = createEl('button', 'btn btn-sm btn-secondary', 'Reset Baseline (SLBR1)');
      resetBtn.type = 'button';
      resetBtn.addEventListener('click', async () => {
        try {
          const res = await api(`/api/v1/slos/${slo.id}/reset-baseline`, {
            method: 'POST',
            body: JSON.stringify({ reason: 'Baseline reset from SRE Studio' })
          });
          showToast(`Baseline reset complete — Ed25519 SLBR1 cert ${res.certificate.certId} issued`);
          await loadAll();
        } catch (err) {
          showToast(err.message, true);
        }
      });
      actions.appendChild(resetBtn);
      card.appendChild(actions);
      container.appendChild(card);
    }
  }

  function renderAlerts(alerts) {
    const tbody = document.getElementById('alertsTbody');
    tbody.textContent = '';
    for (const a of alerts) {
      const tr = document.createElement('tr');
      const sevTd = document.createElement('td');
      sevTd.appendChild(createEl('span', statusPillClass(a.severity), a.severity));
      tr.appendChild(sevTd);
      tr.appendChild(createEl('td', '', `${a.serviceSlug} — ${a.sloName}`));
      tr.appendChild(createEl('td', '', a.tierName));
      tr.appendChild(createEl('td', 'mono', `${a.longBurnRate}x / ${a.shortBurnRate}x (>${a.burnRateThreshold}x)`));
      tr.appendChild(createEl('td', 'mono', `${a.budgetRemainingPercent}%`));
      const stTd = document.createElement('td');
      stTd.appendChild(createEl('span', statusPillClass(a.status), a.status));
      tr.appendChild(stTd);

      const actTd = document.createElement('td');
      if (a.status === 'FIRING') {
        const ackBtn = createEl('button', 'btn btn-sm btn-secondary', 'Ack');
        ackBtn.type = 'button';
        ackBtn.addEventListener('click', async () => {
          await api(`/api/v1/alerts/${a.id}/acknowledge`, { method: 'POST', body: JSON.stringify({ note: 'Investigating' }) });
          showToast(`Alert ${a.id} acknowledged`);
          await loadAll();
        });
        actTd.appendChild(ackBtn);
      }
      if (a.status !== 'RESOLVED') {
        const resBtn = createEl('button', 'btn btn-sm btn-primary', 'Resolve');
        resBtn.type = 'button';
        resBtn.addEventListener('click', async () => {
          await api(`/api/v1/alerts/${a.id}/resolve`, { method: 'POST', body: JSON.stringify({ note: 'Mitigated' }) });
          showToast(`Alert ${a.id} resolved`);
          await loadAll();
        });
        actTd.appendChild(resBtn);
      }
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    }
  }

  function renderMaintenance(windows) {
    const tbody = document.getElementById('maintTbody');
    tbody.textContent = '';
    for (const w of windows) {
      const tr = document.createElement('tr');
      tr.appendChild(createEl('td', 'mono', w.serviceSlug));
      tr.appendChild(createEl('td', '', w.title));
      tr.appendChild(createEl('td', 'mono', w.startAt));
      tr.appendChild(createEl('td', 'mono', w.endAt));
      tr.appendChild(createEl('td', '', w.reason || '-'));
      tbody.appendChild(tr);
    }
  }

  function renderWaivers(waivers) {
    const tbody = document.getElementById('waiversTbody');
    tbody.textContent = '';
    for (const w of waivers) {
      const tr = document.createElement('tr');
      tr.appendChild(createEl('td', 'mono', w.serviceSlug));
      tr.appendChild(createEl('td', 'mono', w.deploySha));
      tr.appendChild(createEl('td', '', w.requestedBy));
      const stTd = document.createElement('td');
      stTd.appendChild(createEl('span', statusPillClass(w.status), w.status));
      tr.appendChild(stTd);
      tr.appendChild(createEl('td', 'mono', w.approvedBy ? `${w.approvedBy} (${w.certificateId || ''})` : '-'));
      tr.appendChild(createEl('td', '', w.reason));
      const actTd = document.createElement('td');
      if (w.status === 'PENDING') {
        const appBtn = createEl('button', 'btn btn-sm btn-primary', 'Approve (SoD)');
        appBtn.type = 'button';
        appBtn.addEventListener('click', async () => {
          try {
            const res = await api(`/api/v1/waivers/${w.id}/approve`, {
              method: 'POST',
              body: JSON.stringify({ comment: 'Approved by SRE Lead' })
            });
            showToast(`Waiver approved — Ed25519 SLOF1 cert ${res.certificate.certId} issued`);
            await loadAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        actTd.appendChild(appBtn);
      }
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    }
  }

  function renderSlaContracts(contracts) {
    const tbody = document.getElementById('slaTbody');
    tbody.textContent = '';
    for (const c of contracts) {
      const ev = c.evaluation;
      const tr = document.createElement('tr');
      tr.appendChild(createEl('td', '', c.customerName));
      tr.appendChild(createEl('td', 'mono', formatUsd(c.monthlyContractValueCents)));
      tr.appendChild(createEl('td', 'mono', `${c.guaranteedSlaPercent}%`));
      tr.appendChild(createEl('td', 'mono', `${ev.compositeAttainmentPercent}%`));
      tr.appendChild(createEl('td', 'mono', `${ev.headroomMinutes}m (${ev.headroomPercent}%)`));
      tr.appendChild(createEl('td', 'mono', `${ev.creditPercent}% (${formatUsd(ev.creditCents)})`));
      const stTd = document.createElement('td');
      stTd.appendChild(createEl('span', statusPillClass(ev.status), ev.status));
      tr.appendChild(stTd);

      const actTd = document.createElement('td');
      const certBtn = createEl('button', 'btn btn-sm btn-primary', 'Mint SLOC1');
      certBtn.type = 'button';
      certBtn.addEventListener('click', async () => {
        try {
          const res = await api(`/api/v1/sla-contracts/${c.id}/certificate`, {
            method: 'POST',
            body: JSON.stringify({})
          });
          showToast(`Issued Ed25519 SLOC1 cert ${res.certificate.certId}`);
          await loadAll();
        } catch (err) {
          showToast(err.message, true);
        }
      });
      actTd.appendChild(certBtn);

      const repLink = createEl('a', 'btn btn-sm btn-secondary', 'A4 Report');
      repLink.href = `/api/v1/sla-contracts/${c.id}/report.html?api_key=${encodeURIComponent(state.apiKey)}`;
      repLink.target = '_blank';
      actTd.appendChild(repLink);
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    }
  }

  function renderPortals(portals) {
    const tbody = document.getElementById('portalsTbody');
    tbody.textContent = '';
    for (const p of portals) {
      const tr = document.createElement('tr');
      tr.appendChild(createEl('td', '', p.customerName));
      tr.appendChild(createEl('td', 'mono', p.pinProtected ? 'scrypt PIN' : 'Open'));
      const stTd = document.createElement('td');
      stTd.appendChild(createEl('span', statusPillClass(p.revoked ? 'REVOKED' : 'HEALTHY'), p.revoked ? 'REVOKED' : 'ACTIVE'));
      tr.appendChild(stTd);

      const actTd = document.createElement('td');
      if (!p.revoked) {
        const openLink = createEl('a', 'btn btn-sm btn-secondary', 'Open');
        openLink.href = p.portalPath;
        openLink.target = '_blank';
        actTd.appendChild(openLink);

        const revBtn = createEl('button', 'btn btn-sm btn-danger', 'Revoke');
        revBtn.type = 'button';
        revBtn.addEventListener('click', async () => {
          await api(`/api/v1/portals/${p.id}/revoke`, { method: 'POST', body: '{}' });
          showToast(`Portal ${p.id} revoked (JTI blocked)`);
          await loadAll();
        });
        actTd.appendChild(revBtn);
      }
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    }
  }

  function renderVault(docs) {
    const tbody = document.getElementById('vaultTbody');
    tbody.textContent = '';
    for (const d of docs) {
      const tr = document.createElement('tr');
      tr.appendChild(createEl('td', 'mono', d.serviceSlug));
      tr.appendChild(createEl('td', '', d.title));
      tr.appendChild(createEl('td', 'mono', d.keyId));
      const actTd = document.createElement('td');
      const decBtn = createEl('button', 'btn btn-sm btn-secondary', 'Decrypt');
      decBtn.type = 'button';
      decBtn.addEventListener('click', async () => {
        try {
          const res = await api(`/api/v1/vault/documents/${d.id}`);
          const pre = document.getElementById('vaultPreviewPre');
          pre.textContent = res.document.content;
          pre.classList.remove('hidden');
        } catch (err) {
          showToast(err.message, true);
        }
      });
      actTd.appendChild(decBtn);
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    }
  }

  function renderWebhooks(webhooks) {
    const tbody = document.getElementById('webhooksTbody');
    tbody.textContent = '';
    for (const w of webhooks) {
      const tr = document.createElement('tr');
      tr.appendChild(createEl('td', 'mono', w.url));
      tr.appendChild(createEl('td', '', w.format));
      const actTd = document.createElement('td');
      const rotBtn = createEl('button', 'btn btn-sm btn-secondary', 'Rotate Secret');
      rotBtn.type = 'button';
      rotBtn.addEventListener('click', async () => {
        await api(`/api/v1/webhooks/${w.id}/rotate-secret`, { method: 'POST', body: '{}' });
        showToast('Webhook dual-secret rotated');
        await loadAll();
      });
      actTd.appendChild(rotBtn);
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    }
  }

  function renderAudit(entries) {
    const tbody = document.getElementById('auditTbody');
    tbody.textContent = '';
    for (const e of entries) {
      const tr = document.createElement('tr');
      tr.appendChild(createEl('td', 'mono', e.seq));
      tr.appendChild(createEl('td', 'mono', e.timestamp));
      tr.appendChild(createEl('td', 'mono', e.action));
      tr.appendChild(createEl('td', '', e.actor));
      tr.appendChild(createEl('td', 'mono', `${e.resourceType}:${e.resourceId || ''}`));
      tr.appendChild(createEl('td', 'mono', `${e.hash.slice(0, 14)}...`));
      tbody.appendChild(tr);
    }
  }

  // Navigation switching
  for (const btn of document.querySelectorAll('.nav-btn')) {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));
      document.querySelectorAll('.view-panel').forEach((p) => p.classList.remove('active'));
      btn.classList.add('active');
      const panel = document.getElementById(`view-${btn.dataset.view}`);
      if (panel) panel.classList.add('active');
    });
  }

  els.connectBtn.addEventListener('click', async () => {
    state.apiKey = els.apiKeyInput.value.trim();
    state.actorEmail = els.actorEmailInput.value.trim() || 'sre-lead@apexcloud.io';
    localStorage.setItem('sloforge_api_key', state.apiKey);
    localStorage.setItem('sloforge_actor_email', state.actorEmail);
    try {
      await loadAll();
      connectSse();
      showToast('Connected to SLOForge Studio');
    } catch (err) {
      els.connStatus.textContent = 'Auth Failed';
      els.connStatus.className = 'status-pill status-danger';
      showToast(err.message, true);
    }
  });

  document.getElementById('refreshBtn').addEventListener('click', () => loadAll().catch((e) => showToast(e.message, true)));

  document.getElementById('runSweepBtn').addEventListener('click', async () => {
    try {
      const rep = await api('/api/v1/radar/sweep', { method: 'POST', body: JSON.stringify({ force: true }) });
      showToast(`Radar Sweep: ${rep.slosEvaluated} SLOs, ${rep.slasEvaluated} SLAs, ${rep.triggeredCount} events`);
      await loadAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('issuePostureBtn').addEventListener('click', async () => {
    try {
      const res = await api('/api/v1/certificates/posture', { method: 'POST', body: '{}' });
      showToast(`Issued Ed25519 SLPS1 Posture Cert: ${res.certificate.certId}`);
      await loadAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('createServiceForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await api('/api/v1/services', {
        method: 'POST',
        body: JSON.stringify(Object.fromEntries(fd.entries()))
      });
      e.target.reset();
      showToast('Service created');
      await loadAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('createSloForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await api('/api/v1/slos', {
        method: 'POST',
        body: JSON.stringify({
          serviceSlug: fd.get('serviceSlug'),
          name: fd.get('name'),
          sliType: fd.get('sliType'),
          budgetingMethod: fd.get('budgetingMethod'),
          targetPercent: Number(fd.get('targetPercent')),
          windowDays: Number(fd.get('windowDays'))
        })
      });
      showToast('SLO created');
      await loadAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('ingestSliForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const sloId = fd.get('sloId');
    try {
      const res = await api(`/api/v1/slos/${sloId}/samples`, {
        method: 'POST',
        body: JSON.stringify({
          samples: [
            {
              goodEvents: Number(fd.get('goodEvents')),
              totalEvents: Number(fd.get('totalEvents')),
              p95Ms: fd.get('p95Ms') ? Number(fd.get('p95Ms')) : null,
              deploySha: fd.get('deploySha') || null
            }
          ]
        })
      });
      showToast(`Ingested sample — Budget Left: ${res.evaluation.budget.budgetRemainingPercent}%`);
      await loadAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('maintenanceForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await api('/api/v1/maintenance', {
        method: 'POST',
        body: JSON.stringify(Object.fromEntries(fd.entries()))
      });
      e.target.reset();
      showToast('Maintenance window scheduled');
      await loadAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('gateEvalForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      const res = await api('/api/v1/gate/evaluate', {
        method: 'POST',
        body: JSON.stringify({
          serviceSlug: fd.get('serviceSlug'),
          deploySha: fd.get('deploySha'),
          changeType: fd.get('changeType'),
          enforce: false
        })
      });
      document.getElementById('gateResultPre').textContent = JSON.stringify(res.gate, null, 2);
      showToast(`Release Gate Verdict: ${res.gate.verdict}`, res.gate.blocked);
      await loadAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('waiverRequestForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await api('/api/v1/waivers', {
        method: 'POST',
        body: JSON.stringify({
          serviceSlug: fd.get('serviceSlug'),
          deploySha: fd.get('deploySha'),
          reason: fd.get('reason'),
          postmortemRef: fd.get('postmortemRef'),
          ttlHours: Number(fd.get('ttlHours'))
        })
      });
      e.target.reset();
      showToast('Freeze waiver requested — awaiting independent SoD approval');
      await loadAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('slaContractForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await api('/api/v1/sla-contracts', {
        method: 'POST',
        body: JSON.stringify({
          customerName: fd.get('customerName'),
          monthlyContractValueCents: Math.round(Number(fd.get('monthlyContractValueUsd')) * 100),
          guaranteedSlaPercent: Number(fd.get('guaranteedSlaPercent')),
          sloIds: [fd.get('sloId')]
        })
      });
      e.target.reset();
      showToast('Enterprise SLA contract registered');
      await loadAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('portalCreateForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      const res = await api('/api/v1/portals', {
        method: 'POST',
        body: JSON.stringify({
          contractId: fd.get('contractId'),
          pin: fd.get('pin') || '',
          ttlHours: Number(fd.get('ttlHours'))
        })
      });
      showToast(`Portal created: ${res.portal.portalPath}`);
      await loadAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('vaultStoreForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await api('/api/v1/vault/documents', {
        method: 'POST',
        body: JSON.stringify({
          serviceSlug: fd.get('serviceSlug'),
          title: fd.get('title'),
          content: fd.get('content'),
          docType: 'postmortem_rca'
        })
      });
      e.target.reset();
      showToast('Encrypted document stored in AES-256-GCM vault');
      await loadAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('rotateVaultBtn').addEventListener('click', async () => {
    try {
      const res = await api('/api/v1/vault/rotate-key', { method: 'POST', body: '{}' });
      showToast(`Vault KEK rotated to ${res.activeKeyId} (${res.reEncryptedCount} docs re-wrapped)`);
      await loadAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('rotateSigningKeyBtn').addEventListener('click', async () => {
    try {
      const res = await api('/api/v1/keys/rotate-signing-key', { method: 'POST', body: '{}' });
      showToast(`Ed25519 JWKS rotated to ${res.activeKid}`);
      await loadAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('verifyCertForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const res = await fetch('/api/v1/certificates/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: String(fd.get('token') || '').trim() })
    }).then((r) => r.json());
    const pre = document.getElementById('verifyCertPre');
    pre.textContent = JSON.stringify(res, null, 2);
    pre.classList.remove('hidden');
  });

  document.getElementById('webhookForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await api('/api/v1/webhooks', {
        method: 'POST',
        body: JSON.stringify({ url: fd.get('url'), format: fd.get('format') })
      });
      e.target.reset();
      showToast('Webhook registered');
      await loadAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('verifyAuditBtn').addEventListener('click', async () => {
    try {
      const check = await api('/api/v1/audit/verify');
      showToast(`SHA-256 Audit Chain: ${check.valid ? 'VALID' : 'TAMPERED'} (${check.total} entries)`, !check.valid);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  if (state.apiKey) {
    loadAll().then(connectSse).catch(() => {});
  }
})();
