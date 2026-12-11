(function () {
  'use strict';

  const state = {
    apiKey: document.getElementById('apiKeyInput').value.trim(),
    entityId: '',
    scenario: 'BASE',
    es: null,
  };

  function showToast(msg) {
    const el = document.getElementById('toast');
    el.textContent = msg;
    el.classList.add('show');
    clearTimeout(el._t);
    el._t = setTimeout(() => el.classList.remove('show'), 4000);
  }

  function fmtUsd(cents) {
    const n = Number(cents || 0);
    const neg = n < 0;
    const abs = Math.abs(n);
    return `${neg ? '-' : ''}$${Math.floor(abs / 100).toLocaleString('en-US')}.${String(abs % 100).padStart(2, '0')}`;
  }

  function statusPill(status) {
    const span = document.createElement('span');
    span.className = 'pill ' + (
      status === 'PASS' || status === 'COMPLIANT' || status === 'EXECUTED' || status === 'CERTIFIED' || status === 'APPROVED'
        ? 'pill-ok'
        : status === 'WATCH' || status === 'WAIVED' || status === 'PENDING_APPROVAL' || status === 'PENDING_CERTIFICATION'
          ? 'pill-warn'
          : 'pill-danger'
    );
    span.textContent = status;
    return span;
  }

  function makeCell(text) {
    const td = document.createElement('td');
    td.textContent = text === null || text === undefined ? '' : String(text);
    return td;
  }

  async function api(method, route, body) {
    const headers = { Accept: 'application/json' };
    if (state.apiKey) headers.Authorization = `Bearer ${state.apiKey}`;
    const init = { method, headers };
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(body);
    }
    const res = await fetch(route, init);
    const text = await res.text();
    let data;
    try {
      data = JSON.parse(text);
    } catch {
      data = { raw: text };
    }
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return data;
  }

  function entityQuery(prefix = '?') {
    return state.entityId ? `${prefix}entityId=${encodeURIComponent(state.entityId)}` : '';
  }

  function connectSse() {
    if (state.es) {
      state.es.close();
      state.es = null;
    }
    const badge = document.getElementById('sseStatus');
    const es = new EventSource(`/api/events?apiKey=${encodeURIComponent(state.apiKey)}`);
    state.es = es;
    es.addEventListener('connected', () => {
      badge.textContent = 'SSE: Live';
      badge.className = 'pill pill-ok';
    });
    es.onerror = () => {
      badge.textContent = 'SSE: Reconnecting';
      badge.className = 'pill pill-warn';
    };
  }

  async function refreshAll() {
    try {
      const ov = await api('GET', `/api/overview${entityQuery()}`);
      renderOverview(ov);

      const sel = document.getElementById('entitySelect');
      if (sel.options.length <= 1 && Array.isArray(ov.entities)) {
        for (const ent of ov.entities) {
          const opt = document.createElement('option');
          opt.value = ent.id;
          opt.textContent = `${ent.name} (${ent.id})`;
          sel.appendChild(opt);
        }
      }

      const [txData, fcData, covData, vaultData, invData, whData, audData] = await Promise.all([
        api('GET', `/api/transactions${entityQuery()}`),
        api('GET', `/api/forecast?scenario=${encodeURIComponent(state.scenario)}${state.entityId ? `&entityId=${encodeURIComponent(state.entityId)}` : ''}`),
        api('GET', `/api/covenants${entityQuery()}`),
        api('GET', `/api/vault/artifacts${entityQuery()}`).catch(() => ({ activeKekId: 'N/A', artifacts: [] })),
        api('GET', `/api/portal/invites${entityQuery()}`).catch(() => ({ invites: [] })),
        api('GET', '/api/webhooks').catch(() => ({ webhooks: [], deliveries: [] })),
        api('GET', '/api/audit').catch(() => ({ verification: { valid: false, count: 0 }, entries: [] })),
      ]);

      renderAccounts(ov.cash.accounts, txData.transactions);
      renderConcentration(ov.concentration, ov.sweeps);
      renderForecast(fcData.forecast);
      renderCovenants(covData.certifications, ov.waivers);
      renderVaultAndInvites(vaultData, invData.invites);
      renderSecurity(audData, whData.webhooks);
    } catch (err) {
      showToast(`Error: ${err.message}`);
    }
  }

  function renderOverview(ov) {
    const kpis = document.getElementById('overviewKpis');
    kpis.textContent = '';
    const cards = [
      ['Total Consolidated Cash', fmtUsd(ov.cash.totalUsdCents), `Unrestricted: ${fmtUsd(ov.cash.unrestrictedUsdCents)}`],
      ['FDIC/SIPC Insured Ratio', `${(ov.concentration.insuredRatioBps / 100).toFixed(2)}%`, `Uninsured: ${fmtUsd(ov.concentration.totalUninsuredUsdCents)}`],
      ['Weighted Portfolio Yield', `${(ov.cash.weightedAverageYieldBps / 100).toFixed(2)}%`, `Annualized: ${fmtUsd(ov.cash.annualizedInterestIncomeUsdCents)}`],
      ['Base Case Runway', ov.forecast.runwayMonths >= 999 ? 'Default Alive' : `${ov.forecast.runwayMonths} mo`, `Net Burn/mo: ${fmtUsd(ov.forecast.avgMonthlyNetBurnCents)}`],
      ['Covenant Posture', ov.covenants.overallStatus, `Breaches: ${ov.covenants.breachCount} | Watch: ${ov.covenants.watchCount}`],
    ];
    for (const [label, val, sub] of cards) {
      const div = document.createElement('div');
      div.className = 'card';
      const l = document.createElement('div');
      l.className = 'kpi-label';
      l.textContent = label;
      const v = document.createElement('div');
      v.className = 'kpi-value';
      v.textContent = val;
      const s = document.createElement('div');
      s.className = 'kpi-sub';
      s.textContent = sub;
      div.append(l, v, s);
      kpis.appendChild(div);
    }

    const expBody = document.getElementById('overviewExposureRows');
    expBody.textContent = '';
    for (const e of ov.concentration.exposures) {
      const tr = document.createElement('tr');
      tr.append(
        makeCell(e.institutionName),
        makeCell(fmtUsd(e.totalUsdCents)),
        makeCell(fmtUsd(e.uninsuredUsdCents)),
        makeCell(`${(e.portfolioShareBps / 100).toFixed(2)}%`)
      );
      const tdS = document.createElement('td');
      tdS.appendChild(statusPill(e.status));
      tr.appendChild(tdS);
      expBody.appendChild(tr);
    }

    const covBody = document.getElementById('overviewCovenantRows');
    covBody.textContent = '';
    for (const c of ov.covenants.covenants) {
      const tr = document.createElement('tr');
      tr.append(makeCell(c.name), makeCell(c.metric), makeCell(String(c.actualValue)));
      const tdS = document.createElement('td');
      tdS.appendChild(statusPill(c.status));
      tr.appendChild(tdS);
      covBody.appendChild(tr);
    }
  }

  function renderAccounts(accounts, txs) {
    const body = document.getElementById('accountsRows');
    body.textContent = '';
    for (const a of accounts) {
      const tr = document.createElement('tr');
      tr.append(
        makeCell(a.id),
        makeCell(a.name),
        makeCell(a.institutionName),
        makeCell(a.insuranceScheme),
        makeCell(`${(a.balanceCents / 100).toLocaleString('en-US')} ${a.currency}`),
        makeCell(fmtUsd(a.usdEquivalentCents)),
        makeCell(`${(a.yieldBps / 100).toFixed(2)}%`),
        makeCell(a.frozen ? 'FROZEN' : a.restricted ? 'RESTRICTED' : 'ACTIVE')
      );
      body.appendChild(tr);
    }

    const txBody = document.getElementById('txRows');
    txBody.textContent = '';
    for (const t of txs.slice(0, 25)) {
      const tr = document.createElement('tr');
      tr.append(
        makeCell(t.id),
        makeCell(t.valueDate),
        makeCell(t.type),
        makeCell(t.description),
        makeCell(fmtUsd(t.usdEquivalentCents)),
        makeCell(t.balanced ? 'YES' : 'NO')
      );
      txBody.appendChild(tr);
    }
  }

  function renderConcentration(conc, sweeps) {
    const recBody = document.getElementById('sweepRecRows');
    recBody.textContent = '';
    for (const r of conc.recommendations) {
      const tr = document.createElement('tr');
      tr.append(
        makeCell(`${r.fromAccountName} (${r.fromAccountId})`),
        makeCell(`${r.toAccountName} (${r.toAccountId})`),
        makeCell(fmtUsd(r.recommendedAmountCents)),
        makeCell(`+${(r.yieldDeltaBps / 100).toFixed(2)}%`),
        makeCell(fmtUsd(r.annualYieldGainCents))
      );
      recBody.appendChild(tr);
    }

    const swpBody = document.getElementById('sweepsRows');
    swpBody.textContent = '';
    for (const s of sweeps) {
      const tr = document.createElement('tr');
      tr.append(
        makeCell(s.id),
        makeCell(`${s.fromAccountId} -> ${s.toAccountId}`),
        makeCell(fmtUsd(s.usdEquivalentCents))
      );
      const tdS = document.createElement('td');
      tdS.appendChild(statusPill(s.status));
      tr.appendChild(tdS);
      tr.appendChild(makeCell(s.proposedBy));
      const tdAct = document.createElement('td');
      if (s.status === 'PENDING_APPROVAL') {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn btn-sm';
        btn.textContent = 'Approve (SoD)';
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/sweeps/${encodeURIComponent(s.id)}/approve`);
            showToast(`Sweep ${s.id} approved & executed (TFSW1 issued)`);
            refreshAll();
          } catch (err) {
            showToast(err.message);
          }
        });
        tdAct.appendChild(btn);
      } else {
        tdAct.textContent = s.certificate ? s.certificate.kid : 'Done';
      }
      tr.appendChild(tdAct);
      swpBody.appendChild(tr);
    }
  }

  function renderForecast(fc) {
    const kpis = document.getElementById('forecastKpis');
    kpis.textContent = '';
    const items = [
      ['Scenario', fc.scenario, fc.scenarioLabel],
      ['Opening Cash', fmtUsd(fc.openingCashUsdCents), `Haircut: ${fmtUsd(fc.liquidityHaircutCents)}`],
      ['Ending Cash (W+13)', fmtUsd(fc.endingCashUsdCents), `Net 13-Wk: ${fmtUsd(fc.net13WeekChangeCents)}`],
      ['Lowest Cash Point', fmtUsd(fc.lowestCashCents), `Week W+${fc.lowestCashWeek}`],
      ['Runway', fc.runwayMonths >= 999 ? 'Default Alive' : `${fc.runwayMonths} mo`, fc.runwayStatus],
    ];
    for (const [l, v, s] of items) {
      const div = document.createElement('div');
      div.className = 'card';
      const elL = document.createElement('div');
      elL.className = 'kpi-label';
      elL.textContent = l;
      const elV = document.createElement('div');
      elV.className = 'kpi-value';
      elV.textContent = v;
      const elS = document.createElement('div');
      elS.className = 'kpi-sub';
      elS.textContent = s;
      div.append(elL, elV, elS);
      kpis.appendChild(div);
    }

    const body = document.getElementById('forecastRows');
    body.textContent = '';
    for (const w of fc.weeks) {
      const tr = document.createElement('tr');
      tr.append(
        makeCell(w.label),
        makeCell(`${w.weekStart} to ${w.weekEnd}`),
        makeCell(fmtUsd(w.openingCashCents)),
        makeCell(fmtUsd(w.inflowsCents)),
        makeCell(fmtUsd(w.outflowsCents)),
        makeCell(fmtUsd(w.netCashFlowCents)),
        makeCell(fmtUsd(w.closingCashCents))
      );
      body.appendChild(tr);
    }
  }

  function renderCovenants(certs, waivers) {
    const cBody = document.getElementById('covCertRows');
    cBody.textContent = '';
    for (const c of certs) {
      const tr = document.createElement('tr');
      tr.append(makeCell(c.id), makeCell(c.periodYm));
      const tdS = document.createElement('td');
      tdS.appendChild(statusPill(c.status));
      tr.appendChild(tdS);
      const tdAct = document.createElement('td');
      if (c.status === 'PENDING_CERTIFICATION') {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn btn-sm';
        btn.textContent = 'Certify (TFCV1)';
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/covenants/certifications/${encodeURIComponent(c.id)}/certify`);
            showToast(`Certified ${c.id} (TFCV1 issued)`);
            refreshAll();
          } catch (err) {
            showToast(err.message);
          }
        });
        tdAct.appendChild(btn);
      } else {
        tdAct.textContent = c.certifiedBy || '';
      }
      tr.appendChild(tdAct);
      cBody.appendChild(tr);
    }

    const wBody = document.getElementById('waiverRows');
    wBody.textContent = '';
    for (const w of waivers) {
      const tr = document.createElement('tr');
      tr.append(makeCell(w.id), makeCell(w.category));
      const tdS = document.createElement('td');
      tdS.appendChild(statusPill(w.status));
      tr.appendChild(tdS);
      const tdAct = document.createElement('td');
      if (w.status === 'PENDING_APPROVAL') {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn btn-sm';
        btn.textContent = 'Approve (TFWA1)';
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/waivers/${encodeURIComponent(w.id)}/approve`);
            showToast(`Waiver ${w.id} approved (TFWA1 issued)`);
            refreshAll();
          } catch (err) {
            showToast(err.message);
          }
        });
        tdAct.appendChild(btn);
      } else {
        tdAct.textContent = w.approvedBy || '';
      }
      tr.appendChild(tdAct);
      wBody.appendChild(tr);
    }
  }

  function renderVaultAndInvites(vaultData, invites) {
    document.getElementById('vaultKekBadge').textContent = `Active KEK: ${vaultData.activeKekId}`;
    const vBody = document.getElementById('vaultRows');
    vBody.textContent = '';
    for (const a of vaultData.artifacts) {
      const tr = document.createElement('tr');
      tr.append(
        makeCell(a.id),
        makeCell(a.category),
        makeCell(a.filename),
        makeCell(a.legalHold ? 'ACTIVE (7y)' : 'OFF'),
        makeCell(a.shredded ? 'SHREDDED' : 'ENCRYPTED')
      );
      const tdAct = document.createElement('td');
      if (!a.shredded) {
        const decBtn = document.createElement('button');
        decBtn.type = 'button';
        decBtn.className = 'btn btn-sm btn-secondary';
        decBtn.textContent = 'Decrypt';
        decBtn.addEventListener('click', async () => {
          try {
            const plain = await api('POST', `/api/vault/artifacts/${encodeURIComponent(a.id)}/decrypt`);
            document.getElementById('vaultDecryptOut').textContent = `${plain.filename}:\n${plain.content}`;
          } catch (err) {
            showToast(err.message);
          }
        });
        tdAct.appendChild(decBtn);
      }
      tr.appendChild(tdAct);
      vBody.appendChild(tr);
    }

    const iBody = document.getElementById('inviteRows');
    iBody.textContent = '';
    for (const inv of invites) {
      const tr = document.createElement('tr');
      tr.append(
        makeCell(inv.id),
        makeCell(inv.entityId),
        makeCell(inv.recipientName),
        makeCell(inv.recipientOrg),
        makeCell(inv.expiresAt)
      );
      iBody.appendChild(tr);
    }
  }

  function renderSecurity(audData, webhooks) {
    document.getElementById('auditSummary').textContent =
      `Audit Chain: ${audData.verification.valid ? 'VERIFIED' : 'TAMPERED'} | Entries: ${audData.verification.count} | Head: ${(audData.verification.headHash || '').slice(0, 16)}...`;

    const whBody = document.getElementById('webhookRows');
    whBody.textContent = '';
    for (const w of webhooks) {
      const tr = document.createElement('tr');
      tr.append(makeCell(w.id), makeCell(w.url), makeCell((w.events || []).join(', ')), makeCell(w.rotatedAt || 'Never'));
      whBody.appendChild(tr);
    }

    const aBody = document.getElementById('auditRows');
    aBody.textContent = '';
    for (const e of (audData.entries || []).slice(0, 25)) {
      const tr = document.createElement('tr');
      tr.append(
        makeCell(e.seq),
        makeCell(e.ts),
        makeCell(e.action),
        makeCell(e.actor),
        makeCell(e.targetId || ''),
        makeCell((e.hash || '').slice(0, 14))
      );
      aBody.appendChild(tr);
    }
  }

  async function downloadProtected(route, filename) {
    const res = await fetch(route, { headers: { Authorization: `Bearer ${state.apiKey}` } });
    if (!res.ok) throw new Error(`Export failed: HTTP ${res.status}`);
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  // Navigation binding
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
    state.entityId = document.getElementById('entitySelect').value;
    connectSse();
    refreshAll();
  });

  document.getElementById('entitySelect').addEventListener('change', (e) => {
    state.entityId = e.target.value;
    refreshAll();
  });

  document.getElementById('runRadarBtn').addEventListener('click', async () => {
    try {
      const r = await api('POST', '/api/radar/sweep', { entityId: state.entityId || null });
      document.getElementById('radarLatestSummary').textContent = `Grade ${r.postureGrade} (${r.postureScore}/100) | Cert KID: ${r.certificate.kid}`;
      showToast('Radar sweep completed (TFPS1 issued)');
      refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('forceRadarBtn').addEventListener('click', async () => {
    try {
      const r = await api('POST', '/api/radar/sweep', { entityId: state.entityId || null, force: true });
      document.getElementById('radarLatestSummary').textContent = `Grade ${r.postureGrade} (${r.postureScore}/100) | Cert KID: ${r.certificate.kid}`;
      showToast('Forced radar sweep completed');
      refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('accountForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('POST', '/api/accounts', {
        entityId: document.getElementById('acctEntity').value.trim(),
        name: document.getElementById('acctName').value.trim(),
        institutionName: document.getElementById('acctInst').value.trim(),
        charterId: document.getElementById('acctCharter').value.trim(),
        accountType: document.getElementById('acctType').value,
        insuranceScheme: document.getElementById('acctInsurance').value,
        currency: document.getElementById('acctCurrency').value.trim(),
        balanceCents: Number(document.getElementById('acctBalance').value),
        yieldBps: Number(document.getElementById('acctYield').value),
      });
      showToast('Bank account added');
      refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('txForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const type = document.getElementById('txType').value;
    const acct = document.getElementById('txAccount').value.trim();
    const payload = {
      type,
      amountCents: Number(document.getElementById('txAmount').value),
      description: document.getElementById('txDesc').value.trim(),
    };
    if (type === 'INTERNAL_TRANSFER') {
      payload.fromAccountId = acct;
      payload.toAccountId = document.getElementById('txToAccount').value.trim();
    } else {
      payload.accountId = acct;
    }
    try {
      await api('POST', '/api/transactions', payload);
      showToast('Double-entry ledger transaction posted');
      refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('sweepForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('POST', '/api/sweeps', {
        fromAccountId: document.getElementById('swpFrom').value.trim(),
        toAccountId: document.getElementById('swpTo').value.trim(),
        amountCents: Number(document.getElementById('swpAmt').value),
        rationale: document.getElementById('swpRationale').value.trim(),
      });
      showToast('Sweep proposed — awaiting dual-control SoD approval');
      refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('refreshForecastBtn').addEventListener('click', () => {
    state.scenario = document.getElementById('scenarioSelect').value;
    refreshAll();
  });

  document.getElementById('forecastForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('POST', '/api/forecast/items', {
        entityId: document.getElementById('fcEntity').value.trim(),
        label: document.getElementById('fcLabel').value.trim(),
        direction: document.getElementById('fcDir').value,
        cadence: document.getElementById('fcCadence').value,
        startWeek: Number(document.getElementById('fcWeek').value),
        amountCents: Number(document.getElementById('fcAmount').value),
      });
      showToast('Forecast item added');
      refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('gateForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const dec = await api('POST', '/api/gate/treasury', {
        entityId: document.getElementById('gateEntity').value.trim(),
        proposedDisbursementCents: Number(document.getElementById('gateAmount').value),
      });
      document.getElementById('gateResult').textContent = JSON.stringify(dec, null, 2);
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('covCertForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('POST', '/api/covenants/certifications', {
        entityId: document.getElementById('ccEntity').value.trim(),
        periodYm: document.getElementById('ccPeriod').value.trim(),
        notes: document.getElementById('ccNotes').value.trim(),
      });
      showToast('Lender covenant package submitted');
      refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('waiverForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('POST', '/api/waivers', {
        entityId: document.getElementById('wavEntity').value.trim(),
        category: document.getElementById('wavCat').value,
        reason: document.getElementById('wavReason').value.trim(),
      });
      showToast('Policy exception waiver proposed');
      refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('vaultForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('POST', '/api/vault/artifacts', {
        entityId: document.getElementById('vEntity').value.trim(),
        category: document.getElementById('vCat').value.trim(),
        filename: document.getElementById('vFile').value.trim(),
        content: document.getElementById('vContent').value,
      });
      showToast('Mandate encrypted and stored in AES-256-GCM vault');
      refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('rotateKekBtn').addEventListener('click', async () => {
    try {
      const r = await api('POST', '/api/vault/rotate-kek');
      showToast(`Vault KEK rotated to ${r.activeKekId}`);
      refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('inviteForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const inv = await api('POST', '/api/portal/invites', {
        entityId: document.getElementById('invEntity').value.trim(),
        recipientName: document.getElementById('invName').value.trim(),
        recipientOrg: document.getElementById('invOrg').value.trim(),
        pin: document.getElementById('invPin').value.trim(),
      });
      showToast(`Portal invite created: ${inv.id}`);
      refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('rotateSigningBtn').addEventListener('click', async () => {
    try {
      const r = await api('POST', '/api/security/rotate-keys');
      showToast(`Ed25519 signing key rotated: ${r.activeKid}`);
      refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('webhookForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const events = document.getElementById('whEvents').value.split(',').map((s) => s.trim()).filter(Boolean);
      await api('POST', '/api/webhooks', {
        url: document.getElementById('whUrl').value.trim(),
        events,
      });
      showToast('Webhook registered');
      refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('exportCashCsvBtn').addEventListener('click', () => {
    downloadProtected(`/api/exports/cash-position.csv${entityQuery()}`, 'treasuryforge-cash-position.csv').catch((e) => showToast(e.message));
  });
  document.getElementById('exportForecastCsvBtn').addEventListener('click', () => {
    downloadProtected(`/api/exports/forecast.csv?scenario=${encodeURIComponent(state.scenario)}${state.entityId ? `&entityId=${encodeURIComponent(state.entityId)}` : ''}`, 'treasuryforge-13week-forecast.csv').catch((e) => showToast(e.message));
  });
  document.getElementById('exportCovenantsCsvBtn').addEventListener('click', () => {
    downloadProtected(`/api/exports/covenants.csv${entityQuery()}`, 'treasuryforge-covenants.csv').catch((e) => showToast(e.message));
  });
  document.getElementById('exportBoardHtmlBtn').addEventListener('click', () => {
    downloadProtected(`/api/exports/board-pack.html${entityQuery()}`, 'treasuryforge-board-pack.html').catch((e) => showToast(e.message));
  });

  connectSse();
  refreshAll();
})();
