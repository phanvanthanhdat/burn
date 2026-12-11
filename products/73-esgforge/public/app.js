(function () {
  'use strict';

  const state = {
    apiKey: 'esg_adm_demo_master_key_0001',
    entityId: 'ent_us_hq',
    period: 'FY2026',
    activeView: 'dashboard',
    sse: null,
  };

  function el(tag, text, className) {
    const node = document.createElement(tag);
    if (text !== undefined && text !== null) node.textContent = String(text);
    if (className) node.className = className;
    return node;
  }

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function showStatus(msg, isError = false) {
    const banner = document.getElementById('status-banner');
    banner.textContent = msg;
    banner.className = isError ? 'status-banner error' : 'status-banner';
  }

  async function api(path, options = {}) {
    const headers = Object.assign(
      { Authorization: `Bearer ${state.apiKey}` },
      options.body ? { 'Content-Type': 'application/json' } : {},
      options.headers || {}
    );
    const res = await fetch(path, {
      method: options.method || 'GET',
      headers,
      body: options.body ? JSON.stringify(options.body) : undefined,
    });
    const text = await res.text();
    let data = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch {
      data = { raw: text };
    }
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return data;
  }

  function makeKpiCard(label, value, sub) {
    const card = el('div', null, 'kpi-card');
    card.appendChild(el('div', label, 'kpi-label'));
    card.appendChild(el('div', value, 'kpi-value'));
    card.appendChild(el('div', sub, 'kpi-sub'));
    return card;
  }

  function connectSse() {
    if (state.sse) {
      state.sse.close();
      state.sse = null;
    }
    const feed = document.getElementById('sse-feed');
    const es = new EventSource(`/api/stream?apiKey=${encodeURIComponent(state.apiKey)}`);
    state.sse = es;
    const pushLine = (txt) => {
      const row = el('div', `[${new Date().toISOString().slice(11, 19)}] ${txt}`);
      feed.prepend(row);
      while (feed.children.length > 25) feed.removeChild(feed.lastChild);
    };
    es.addEventListener('connected', () => {
      clearNode(feed);
      pushLine('SSE connected (entity-scoped live stream)');
    });
    ['activity.recorded', 'rec.retired', 'period_lock.assured', 'disclosure.certified', 'radar.sweep_executed'].forEach(
      (ev) => {
        es.addEventListener(ev, (e) => {
          pushLine(`${ev}: ${e.data}`);
        });
      }
    );
  }

  async function loadBootstrap() {
    const me = await api('/api/me');
    document.getElementById('actor-badge').textContent = `${me.role} — ${me.name}`;

    const entRes = await api('/api/entities');
    const entSel = document.getElementById('entity-select');
    clearNode(entSel);
    for (const e of entRes.entities) {
      const opt = el('option', `${e.name} (${e.boundaryMethod})`);
      opt.value = e.id;
      entSel.appendChild(opt);
    }
    if (!entRes.entities.some((e) => e.id === state.entityId) && entRes.entities.length > 0) {
      state.entityId = entRes.entities[0].id;
    }
    entSel.value = state.entityId;

    const facRes = await api('/api/factors');
    const facSel = document.getElementById('act-factor');
    clearNode(facSel);
    for (const f of facRes.factors) {
      const opt = el('option', `[${f.scope}] ${f.code} (${f.gramsPerUnit} g/${f.unit})`);
      opt.value = f.code;
      facSel.appendChild(opt);
    }
  }

  async function renderDashboard() {
    const [inv, rd] = await Promise.all([
      api(`/api/inventory/summary?entityId=${encodeURIComponent(state.entityId)}&period=${encodeURIComponent(state.period)}`),
      api(`/api/assurance/readiness?entityId=${encodeURIComponent(state.entityId)}&period=${encodeURIComponent(state.period)}`),
    ]);

    const kpis = document.getElementById('dashboard-kpis');
    clearNode(kpis);
    kpis.appendChild(makeKpiCard('Total Market-Based', `${inv.totalMarketTonnes} tCO2e`, `Location-Based: ${inv.totalLocationTonnes} tCO2e`));
    kpis.appendChild(makeKpiCard('Scope 1 / 2(Mkt) / 3', `${inv.scope1Tonnes} / ${inv.scope2MarketTonnes} / ${inv.scope3Tonnes} t`, `Activities: ${inv.activityCount}`));
    kpis.appendChild(makeKpiCard('Scope 2 REC Coverage', `${(inv.recCoverageBps / 100).toFixed(1)}%`, `${inv.scope2MatchedRecKwh} / ${inv.scope2KwhTotal} kWh`));
    kpis.appendChild(makeKpiCard('CSRD/ISSB S2 Readiness', `${(rd.readiness.readinessScoreBps / 100).toFixed(1)}% (${rd.readiness.status})`, `Weighted PCAF DQS: ${inv.weightedDqs}`));
    kpis.appendChild(makeKpiCard('Carbon Intensity', `${inv.intensity.tonnesPerMillionUsdArr} t/$1M ARR`, `${inv.intensity.tonnesPerFte} tCO2e / FTE`));

    const body = document.getElementById('dash-scope3-body');
    clearNode(body);
    for (const [cat, val] of Object.entries(inv.scope3ByCategory || {})) {
      const tr = el('tr');
      tr.appendChild(el('td', cat));
      tr.appendChild(el('td', val.grams, 'mono'));
      tr.appendChild(el('td', `${val.tonnes} tCO2e`));
      body.appendChild(tr);
    }
  }

  async function renderLedger() {
    const data = await api(`/api/activities?entityId=${encodeURIComponent(state.entityId)}&period=${encodeURIComponent(state.period)}`);
    const body = document.getElementById('activities-body');
    clearNode(body);
    for (const a of data.activities) {
      const tr = el('tr');
      tr.appendChild(el('td', a.id, 'mono'));
      tr.appendChild(el('td', a.scope));
      tr.appendChild(el('td', a.category));
      tr.appendChild(el('td', a.description));
      tr.appendChild(el('td', `${a.quantity} ${a.unit}`));
      tr.appendChild(el('td', a.factorSnapshot.code, 'mono'));
      tr.appendChild(el('td', (a.locationGrams / 1000000).toFixed(3)));
      tr.appendChild(el('td', `DQS ${a.dqs}`));
      body.appendChild(tr);
    }
  }

  async function renderRecs() {
    const data = await api(`/api/recs?entityId=${encodeURIComponent(state.entityId)}`);
    const body = document.getElementById('recs-body');
    const sel = document.getElementById('ret-rec-id');
    clearNode(body);
    clearNode(sel);
    for (const r of data.recs) {
      const tr = el('tr');
      tr.appendChild(el('td', r.serialNumber, 'mono'));
      tr.appendChild(el('td', r.instrumentType));
      tr.appendChild(el('td', r.marketBoundary));
      tr.appendChild(el('td', r.vintageYear));
      tr.appendChild(el('td', r.totalKwh));
      tr.appendChild(el('td', r.retiredKwh));
      tr.appendChild(el('td', r.remainingKwh));
      body.appendChild(tr);

      const opt = el('option', `${r.serialNumber} (${r.remainingKwh} kWh left)`);
      opt.value = r.id;
      sel.appendChild(opt);
    }
  }

  async function renderTargets() {
    const [tData, sData] = await Promise.all([
      api(`/api/targets/trajectory?entityId=${encodeURIComponent(state.entityId)}&period=${encodeURIComponent(state.period)}`),
      api(`/api/suppliers?entityId=${encodeURIComponent(state.entityId)}`),
    ]);
    const trj = tData.trajectory;
    const kpis = document.getElementById('sbti-kpis');
    clearNode(kpis);
    kpis.appendChild(makeKpiCard('SBTi 1.5C Status', trj.status, `Budget: ${trj.budgetTonnes} t | Actual: ${trj.actualMarketTonnes} t`));
    kpis.appendChild(makeKpiCard('Shadow Carbon Liability', `$${(trj.shadowCarbonLiabilityCents / 100).toFixed(2)}`, `@ $${(trj.internalCarbonPriceCentsPerTonne / 100).toFixed(2)}/tCO2e`));
    kpis.appendChild(makeKpiCard('Planned Abatement', `${trj.plannedAbatementTonnes} tCO2e/yr`, `Base-Year Recalc: ${trj.baseYearRecalcRequired ? 'REQUIRED' : 'No'}`));
    kpis.appendChild(makeKpiCard('Supplier Primary Data', `${(sData.primarySpendCoverageBps / 100).toFixed(1)}%`, `SBTi Spend Coverage: ${(sData.sbtiSpendCoverageBps / 100).toFixed(1)}%`));

    const ibody = document.getElementById('initiatives-body');
    clearNode(ibody);
    for (const i of tData.initiatives) {
      const tr = el('tr');
      tr.appendChild(el('td', i.title));
      tr.appendChild(el('td', i.scope));
      tr.appendChild(el('td', `${i.annualAbatementTonnes} t/yr`));
      tr.appendChild(el('td', `$${(i.macCentsPerTonne / 100).toFixed(2)}`));
      tr.appendChild(el('td', i.status));
      ibody.appendChild(tr);
    }

    const sbody = document.getElementById('suppliers-body');
    clearNode(sbody);
    for (const s of sData.suppliers) {
      const tr = el('tr');
      tr.appendChild(el('td', s.name));
      tr.appendChild(el('td', `$${Number(s.annualSpendUsd).toLocaleString()}`));
      tr.appendChild(el('td', s.dataStatus));
      tr.appendChild(el('td', s.sbtiCommitted ? 'YES' : 'NO'));
      tr.appendChild(el('td', s.cdpScore));
      sbody.appendChild(tr);
    }
  }

  async function renderAssurance() {
    const data = await api(`/api/assurance/readiness?entityId=${encodeURIComponent(state.entityId)}&period=${encodeURIComponent(state.period)}`);
    const rbody = document.getElementById('readiness-body');
    clearNode(rbody);
    for (const c of data.readiness.checks) {
      const tr = el('tr');
      tr.appendChild(el('td', c.code, 'mono'));
      tr.appendChild(el('td', c.framework));
      tr.appendChild(el('td', c.title));
      const tdSt = el('td');
      tdSt.appendChild(el('span', c.passed ? 'PASS' : c.blocking ? 'BLOCK' : 'WARN', c.passed ? 'badge' : c.blocking ? 'badge badge-danger' : 'badge badge-warn'));
      tr.appendChild(tdSt);
      tr.appendChild(el('td', c.detail));
      rbody.appendChild(tr);
    }

    const lbody = document.getElementById('locks-body');
    clearNode(lbody);
    for (const l of data.periodLocks) {
      const tr = el('tr');
      tr.appendChild(el('td', l.id, 'mono'));
      tr.appendChild(el('td', 'PERIOD_LOCK (ESGG1)'));
      tr.appendChild(el('td', l.period));
      tr.appendChild(el('td', l.status));
      const tdAct = el('td');
      if (l.status !== 'LOCKED') {
        const btn = el('button', 'Assure (SoD)', 'btn');
        btn.type = 'button';
        btn.addEventListener('click', async () => {
          try {
            await api(`/api/assurance/period-locks/${l.id}/approve`, { method: 'POST', body: {} });
            showStatus(`Period lock ${l.id} assured with ESGG1 certificate`);
            await refreshCurrentView();
          } catch (err) {
            showStatus(err.message, true);
          }
        });
        tdAct.appendChild(btn);
      } else {
        tdAct.appendChild(el('span', 'LOCKED', 'badge'));
      }
      tr.appendChild(tdAct);
      lbody.appendChild(tr);
    }

    for (const d of data.disclosures) {
      const tr = el('tr');
      tr.appendChild(el('td', d.id, 'mono'));
      tr.appendChild(el('td', 'CSRD_CERT (ESGC1)'));
      tr.appendChild(el('td', d.period));
      tr.appendChild(el('td', d.status));
      const tdAct = el('td');
      if (d.status !== 'CERTIFIED') {
        const btn = el('button', 'Certify (SoD)', 'btn');
        btn.type = 'button';
        btn.addEventListener('click', async () => {
          try {
            await api(`/api/assurance/disclosures/${d.id}/certify`, { method: 'POST', body: {} });
            showStatus(`Disclosure ${d.id} certified with ESGC1 certificate`);
            await refreshCurrentView();
          } catch (err) {
            showStatus(err.message, true);
          }
        });
        tdAct.appendChild(btn);
      } else {
        tdAct.appendChild(el('span', 'CERTIFIED', 'badge'));
      }
      tr.appendChild(tdAct);
      lbody.appendChild(tr);
    }

    const wbody = document.getElementById('waivers-body');
    clearNode(wbody);
    for (const w of data.waivers) {
      const tr = el('tr');
      tr.appendChild(el('td', w.id, 'mono'));
      tr.appendChild(el('td', w.waiverType));
      tr.appendChild(el('td', w.status));
      const tdAct = el('td');
      if (w.status !== 'APPROVED') {
        const btn = el('button', 'Approve (SoD)', 'btn');
        btn.type = 'button';
        btn.addEventListener('click', async () => {
          try {
            await api(`/api/assurance/waivers/${w.id}/approve`, { method: 'POST', body: {} });
            showStatus(`Waiver ${w.id} approved with ESGW1 certificate`);
            await refreshCurrentView();
          } catch (err) {
            showStatus(err.message, true);
          }
        });
        tdAct.appendChild(btn);
      } else {
        tdAct.appendChild(el('span', 'APPROVED', 'badge'));
      }
      tr.appendChild(tdAct);
      wbody.appendChild(tr);
    }
  }

  async function renderVault() {
    const vData = await api(`/api/vault/artifacts?entityId=${encodeURIComponent(state.entityId)}`);
    const vbody = document.getElementById('vault-body');
    clearNode(vbody);
    for (const a of vData.artifacts) {
      const tr = el('tr');
      tr.appendChild(el('td', a.id, 'mono'));
      tr.appendChild(el('td', a.filename));
      tr.appendChild(el('td', a.category));
      tr.appendChild(el('td', a.legalHold ? '10-YR HOLD' : a.shredded ? 'SHREDDED' : 'OPEN'));
      const tdAct = el('td');
      if (!a.shredded) {
        const btn = el('button', 'Decrypt', 'btn btn-secondary');
        btn.type = 'button';
        btn.addEventListener('click', async () => {
          try {
            const dec = await api(`/api/vault/artifacts/${a.id}/decrypt`);
            showStatus(`Decrypted ${dec.filename} (SHA-256 verified): ${dec.content.slice(0, 120)}`);
          } catch (err) {
            showStatus(err.message, true);
          }
        });
        tdAct.appendChild(btn);
      }
      tr.appendChild(tdAct);
      vbody.appendChild(tr);
    }

    try {
      const pData = await api('/api/portal/invites');
      const ibody = document.getElementById('invites-body');
      clearNode(ibody);
      for (const inv of pData.invites) {
        const tr = el('tr');
        tr.appendChild(el('td', inv.id, 'mono'));
        tr.appendChild(el('td', inv.buyerCompany));
        tr.appendChild(el('td', inv.rfpReference));
        tr.appendChild(el('td', inv.revoked ? 'REVOKED' : 'ACTIVE'));
        const tdAct = el('td');
        if (!inv.revoked) {
          const btn = el('button', 'Revoke', 'btn btn-danger');
          btn.type = 'button';
          btn.addEventListener('click', async () => {
            try {
              await api('/api/portal/revoke', { method: 'POST', body: { inviteId: inv.id } });
              showStatus(`Revoked buyer invite ${inv.id} & all active JTIs`);
              await renderVault();
            } catch (err) {
              showStatus(err.message, true);
            }
          });
          tdAct.appendChild(btn);
        }
        tr.appendChild(tdAct);
        ibody.appendChild(tr);
      }
    } catch {
      // Role may not have portal invite listing permission
    }
  }

  async function renderGovernance() {
    const aData = await api('/api/audit');
    document.getElementById('audit-status-text').textContent = `SHA-256 Audit Chain: ${
      aData.verification.valid ? 'VERIFIED INTACT' : 'TAMPERED'
    } (${aData.verification.count} entries)`;
    const abody = document.getElementById('audit-body');
    clearNode(abody);
    for (const e of aData.entries.slice().reverse().slice(0, 25)) {
      const tr = el('tr');
      tr.appendChild(el('td', e.seq));
      tr.appendChild(el('td', e.ts));
      tr.appendChild(el('td', e.action));
      tr.appendChild(el('td', e.actor));
      tr.appendChild(el('td', e.hash.slice(0, 20), 'mono'));
      abody.appendChild(tr);
    }

    try {
      const wData = await api('/api/webhooks');
      const wbody = document.getElementById('webhooks-body');
      clearNode(wbody);
      for (const w of wData.webhooks) {
        const tr = el('tr');
        tr.appendChild(el('td', w.id, 'mono'));
        tr.appendChild(el('td', w.url, 'mono'));
        tr.appendChild(el('td', w.hasPreviousSecret ? 'Dual-Secret Active' : 'Primary'));
        wbody.appendChild(tr);
      }
    } catch {
      // Role without webhook permission
    }
  }

  async function refreshCurrentView() {
    try {
      if (state.activeView === 'dashboard') await renderDashboard();
      else if (state.activeView === 'ledger') await renderLedger();
      else if (state.activeView === 'recs') await renderRecs();
      else if (state.activeView === 'targets') await renderTargets();
      else if (state.activeView === 'assurance') await renderAssurance();
      else if (state.activeView === 'vault') await renderVault();
      else if (state.activeView === 'governance') await renderGovernance();
    } catch (err) {
      showStatus(err.message, true);
    }
  }

  function downloadBlob(path, filename) {
    fetch(path, { headers: { Authorization: `Bearer ${state.apiKey}` } })
      .then((r) => r.blob())
      .then((blob) => {
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
      })
      .catch((err) => showStatus(err.message, true));
  }

  function bindEvents() {
    document.querySelectorAll('.nav-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));
        btn.classList.add('active');
        state.activeView = btn.getAttribute('data-view');
        document.getElementById('view-title').textContent = btn.textContent;
        document.querySelectorAll('.view-section').forEach((sec) => sec.classList.remove('active'));
        document.getElementById(`view-${state.activeView}`).classList.add('active');
        refreshCurrentView();
      });
    });

    document.getElementById('api-key-select').addEventListener('change', async (e) => {
      state.apiKey = e.target.value;
      await loadBootstrap();
      connectSse();
      await refreshCurrentView();
    });

    document.getElementById('entity-select').addEventListener('change', (e) => {
      state.entityId = e.target.value;
      refreshCurrentView();
    });

    document.getElementById('period-select').addEventListener('change', (e) => {
      state.period = e.target.value;
      refreshCurrentView();
    });

    document.getElementById('refresh-btn').addEventListener('click', refreshCurrentView);

    document.getElementById('activity-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const out = await api('/api/activities', {
          method: 'POST',
          body: {
            entityId: state.entityId,
            period: state.period,
            factorCode: document.getElementById('act-factor').value,
            quantity: Number(document.getElementById('act-qty').value),
            dqs: Number(document.getElementById('act-dqs').value),
            facility: document.getElementById('act-facility').value,
            description: document.getElementById('act-desc').value,
          },
        });
        showStatus(`Recorded activity ${out.activity.id}: ${out.activity.locationGrams} gCO2e`);
        await renderLedger();
      } catch (err) {
        showStatus(err.message, true);
      }
    });

    document.getElementById('rec-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const rec = await api('/api/recs', {
          method: 'POST',
          body: {
            entityId: state.entityId,
            serialNumber: document.getElementById('rec-serial').value,
            instrumentType: document.getElementById('rec-type').value,
            marketBoundary: document.getElementById('rec-boundary').value,
            vintageYear: Number(document.getElementById('rec-vintage').value),
            totalKwh: Number(document.getElementById('rec-kwh').value),
          },
        });
        showStatus(`Registered REC ${rec.serialNumber}`);
        await renderRecs();
      } catch (err) {
        showStatus(err.message, true);
      }
    });

    document.getElementById('retire-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const res = await api('/api/recs/retire', {
          method: 'POST',
          body: {
            recId: document.getElementById('ret-rec-id').value,
            entityId: state.entityId,
            period: state.period,
            kwh: Number(document.getElementById('ret-kwh').value),
          },
        });
        showStatus(`Retired ${res.retirement.kwh} kWh to ${state.period}`);
        await renderRecs();
      } catch (err) {
        showStatus(err.message, true);
      }
    });

    document.getElementById('initiative-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const init = await api('/api/targets/initiatives', {
          method: 'POST',
          body: {
            entityId: state.entityId,
            title: document.getElementById('ini-title').value,
            scope: document.getElementById('ini-scope').value,
            annualAbatementGrams: Number(document.getElementById('ini-grams').value),
            costCents: Number(document.getElementById('ini-cost').value),
          },
        });
        showStatus(`Added abatement lever ${init.id}`);
        await renderTargets();
      } catch (err) {
        showStatus(err.message, true);
      }
    });

    document.getElementById('supplier-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const sup = await api('/api/suppliers', {
          method: 'POST',
          body: {
            entityId: state.entityId,
            name: document.getElementById('sup-name').value,
            annualSpendUsd: Number(document.getElementById('sup-spend').value),
            dataStatus: document.getElementById('sup-status').value,
            cdpScore: document.getElementById('sup-cdp').value,
          },
        });
        showStatus(`Registered supplier ${sup.name}`);
        await renderTargets();
      } catch (err) {
        showStatus(err.message, true);
      }
    });

    document.getElementById('btn-init-lock').addEventListener('click', async () => {
      try {
        const lock = await api('/api/assurance/period-locks', {
          method: 'POST',
          body: { entityId: state.entityId, period: state.period },
        });
        showStatus(`Initiated period lock ${lock.id} (switch to ASSURANCE_REVIEWER to approve)`);
        await renderAssurance();
      } catch (err) {
        showStatus(err.message, true);
      }
    });

    document.getElementById('btn-req-disc').addEventListener('click', async () => {
      try {
        const disc = await api('/api/assurance/disclosures', {
          method: 'POST',
          body: { entityId: state.entityId, period: state.period },
        });
        showStatus(`Requested CSRD/ISSB S2 cert ${disc.id} (requires independent SoD reviewer)`);
        await renderAssurance();
      } catch (err) {
        showStatus(err.message, true);
      }
    });

    document.getElementById('btn-run-radar').addEventListener('click', async () => {
      try {
        const sw = await api('/api/radar/sweep', {
          method: 'POST',
          body: { entityId: state.entityId, period: state.period },
        });
        showStatus(`Radar sweep ${sw.id} complete (${sw.alerts.length} alerts, ESGP1 signed)`);
        await renderAssurance();
      } catch (err) {
        showStatus(err.message, true);
      }
    });

    document.getElementById('btn-rfp-gate').addEventListener('click', async () => {
      try {
        const g = await api(`/api/gate/rfp-check?entityId=${encodeURIComponent(state.entityId)}&period=${encodeURIComponent(state.period)}`);
        showStatus(`RFP Gate PASS (${(g.readinessScoreBps / 100).toFixed(1)}% readiness)`);
      } catch (err) {
        showStatus(`RFP Gate BLOCKED: ${err.message}`, true);
      }
    });

    document.getElementById('waiver-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const w = await api('/api/assurance/waivers', {
          method: 'POST',
          body: {
            entityId: state.entityId,
            waiverType: document.getElementById('wav-type').value,
            reason: document.getElementById('wav-reason').value,
          },
        });
        showStatus(`Waiver ${w.id} requested`);
        await renderAssurance();
      } catch (err) {
        showStatus(err.message, true);
      }
    });

    document.getElementById('vault-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const a = await api('/api/vault/artifacts', {
          method: 'POST',
          body: {
            entityId: state.entityId,
            period: state.period,
            category: document.getElementById('vlt-cat').value,
            filename: document.getElementById('vlt-file').value,
            content: document.getElementById('vlt-content').value,
            legalHold: true,
          },
        });
        showStatus(`Stored encrypted artifact ${a.id} (AES-256-GCM + 10-yr hold)`);
        await renderVault();
      } catch (err) {
        showStatus(err.message, true);
      }
    });

    document.getElementById('btn-rotate-kek').addEventListener('click', async () => {
      try {
        const out = await api('/api/vault/rotate-kek', { method: 'POST', body: {} });
        showStatus(`Vault KEK rotated to ${out.activeKekId} (${out.rewrappedDeks} DEKs re-wrapped)`);
      } catch (err) {
        showStatus(err.message, true);
      }
    });

    document.getElementById('invite-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const inv = await api('/api/portal/invites', {
          method: 'POST',
          body: {
            entityId: state.entityId,
            period: state.period,
            buyerCompany: document.getElementById('inv-company').value,
            buyerEmail: document.getElementById('inv-email').value,
            rfpReference: document.getElementById('inv-ref').value,
            pin: document.getElementById('inv-pin').value,
          },
        });
        showStatus(`Created buyer portal invite ${inv.id}`);
        await renderVault();
      } catch (err) {
        showStatus(err.message, true);
      }
    });

    document.getElementById('webhook-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const wh = await api('/api/webhooks', {
          method: 'POST',
          body: { url: document.getElementById('wh-url').value, entityId: state.entityId },
        });
        showStatus(`Registered webhook ${wh.id}`);
        await renderGovernance();
      } catch (err) {
        showStatus(err.message, true);
      }
    });

    document.getElementById('btn-rot-jwks').addEventListener('click', async () => {
      try {
        const out = await api('/api/security/rotate-keys', { method: 'POST', body: {} });
        showStatus(`Rotated Ed25519 JWKS active kid: ${out.activeKid}`);
      } catch (err) {
        showStatus(err.message, true);
      }
    });

    document.getElementById('btn-exp-act').addEventListener('click', () =>
      downloadBlob(`/api/exports/activities.csv?entityId=${encodeURIComponent(state.entityId)}`, 'esgforge-activities.csv')
    );
    document.getElementById('btn-exp-recs').addEventListener('click', () =>
      downloadBlob(`/api/exports/recs.csv?entityId=${encodeURIComponent(state.entityId)}`, 'esgforge-recs.csv')
    );
    document.getElementById('btn-exp-sup').addEventListener('click', () =>
      downloadBlob(`/api/exports/suppliers.csv?entityId=${encodeURIComponent(state.entityId)}`, 'esgforge-suppliers.csv')
    );
    document.getElementById('btn-exp-html').addEventListener('click', () =>
      downloadBlob(`/api/exports/assurance-report.html?entityId=${encodeURIComponent(state.entityId)}&period=${encodeURIComponent(state.period)}`, 'esgforge-assurance-report.html')
    );
    document.getElementById('btn-exp-bundle').addEventListener('click', () =>
      downloadBlob(`/api/exports/forensic-bundle?entityId=${encodeURIComponent(state.entityId)}&period=${encodeURIComponent(state.period)}`, 'esgforge-forensic-bundle.json')
    );
  }

  async function init() {
    bindEvents();
    try {
      await loadBootstrap();
      connectSse();
      await refreshCurrentView();
    } catch (err) {
      showStatus(err.message, true);
    }
  }

  init();
})();
