'use strict';

(function () {
  const state = {
    apiKey: '',
    period: '2026-12',
    reps: []
  };

  function $(id) {
    return document.getElementById(id);
  }

  function usd(cents) {
    return '$' + (Number(cents || 0) / 100).toLocaleString('en-US', {
      minimumFractionDigits: 2,
      maximumFractionDigits: 2
    });
  }

  function setStatus(msg) {
    $('statusBanner').textContent = msg;
  }

  async function api(path, options) {
    const opts = Object.assign({ method: 'GET' }, options || {});
    const headers = Object.assign({}, opts.headers || {});
    if (state.apiKey) headers['Authorization'] = 'Bearer ' + state.apiKey;
    if (opts.body && typeof opts.body !== 'string') {
      headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(opts.body);
    }
    const res = await fetch(path, Object.assign({}, opts, { headers }));
    const ct = res.headers.get('content-type') || '';
    const data = ct.includes('application/json') ? await res.json() : await res.text();
    if (!res.ok) {
      const errMsg = data && data.error ? data.error : ('HTTP ' + res.status);
      throw new Error(errMsg);
    }
    return data;
  }

  function makeCell(text) {
    const td = document.createElement('td');
    td.textContent = text === null || text === undefined ? '' : String(text);
    return td;
  }

  function makeRow(cells) {
    const tr = document.createElement('tr');
    for (const c of cells) {
      if (c instanceof Node) {
        const td = document.createElement('td');
        td.appendChild(c);
        tr.appendChild(td);
      } else {
        tr.appendChild(makeCell(c));
      }
    }
    return tr;
  }

  function renderKpis(overview) {
    const grid = $('kpiGrid');
    grid.replaceChildren();
    const items = [
      ['Active Reps', String(overview.kpis.activeReps)],
      ['Booked ACV (' + overview.period + ')', usd(overview.kpis.totalBookedAcvCents)],
      ['Earned Comm (' + overview.period + ')', usd(overview.kpis.totalCommissionCents)],
      ['Payroll Gate', overview.gate.decision],
      ['Open Disputes', String(overview.kpis.openDisputes)],
      ['ASC 606 Ledger', overview.kpis.asc606Balanced ? 'BALANCED' : 'DRIFT']
    ];
    for (const [label, val] of items) {
      const card = document.createElement('div');
      card.className = 'kpi-card';
      const l = document.createElement('div');
      l.className = 'kpi-label';
      l.textContent = label;
      const v = document.createElement('div');
      v.className = 'kpi-value';
      v.textContent = val;
      card.append(l, v);
      grid.appendChild(card);
    }
  }

  function populateRepSelects(reps) {
    state.reps = reps;
    for (const selectId of ['dealRepSelect', 'simRepSelect']) {
      const sel = $(selectId);
      if (!sel) continue;
      sel.replaceChildren();
      for (const r of reps) {
        const opt = document.createElement('option');
        opt.value = r.id;
        opt.textContent = r.fullName + ' (' + r.roleTitle + ')';
        sel.appendChild(opt);
      }
    }
  }

  async function refreshAll() {
    try {
      const q = '?period=' + encodeURIComponent(state.period);
      const [overview, plansRes, repsRes, dealsRes, runsRes, ascRes, dispRes, vaultRes, portalsRes, auditRes] = await Promise.all([
        api('/api/overview' + q),
        api('/api/plans'),
        api('/api/reps' + q),
        api('/api/deals'),
        api('/api/payroll/runs'),
        api('/api/asc606/schedules'),
        api('/api/disputes'),
        api('/api/vault/documents'),
        api('/api/portals'),
        api('/api/audit')
      ]);

      renderKpis(overview);
      populateRepSelects(repsRes.reps || []);

      const attBody = $('attainmentBody');
      attBody.replaceChildren();
      for (const a of overview.attainment || []) {
        attBody.appendChild(makeRow([
          a.fullName,
          a.roleTitle,
          a.planCode,
          usd(a.quotaCents),
          usd(a.creditedAcvCents),
          (a.attainmentBps / 100).toFixed(1) + '%',
          usd(a.earnedCommissionCents),
          a.planAcknowledged ? 'Acknowledged' : 'Pending'
        ]));
      }

      const plansBody = $('plansBody');
      plansBody.replaceChildren();
      for (const p of plansRes.plans || []) {
        plansBody.appendChild(makeRow([
          p.code,
          p.name,
          p.model,
          p.clawbackWindowDays + 'd',
          p.amortizationMonths + 'm',
          p.planVersionSha256.slice(0, 14) + '...'
        ]));
      }

      const dealsBody = $('dealsBody');
      dealsBody.replaceChildren();
      for (const d of dealsRes.deals || []) {
        dealsBody.appendChild(makeRow([
          d.id,
          d.period,
          d.customerName,
          usd(d.acvCents),
          d.termMonths + 'm',
          usd(d.totalCommissionCents),
          d.status
        ]));
      }

      const payrollBody = $('payrollBody');
      payrollBody.replaceChildren();
      for (const r of runsRes.runs || []) {
        let actionNode = document.createElement('span');
        if (r.status === 'pending_approval') {
          const btn = document.createElement('button');
          btn.className = 'btn-secondary';
          btn.type = 'button';
          btn.textContent = 'Approve & Lock';
          btn.addEventListener('click', async () => {
            try {
              await api('/api/payroll/runs/' + encodeURIComponent(r.id) + '/approve', { method: 'POST', body: {} });
              setStatus('Payroll run ' + r.id + ' approved & locked.');
              await refreshAll();
            } catch (err) {
              setStatus('Approve failed: ' + err.message);
            }
          });
          actionNode = btn;
        } else {
          actionNode.textContent = r.certId || 'Locked';
        }
        payrollBody.appendChild(makeRow([
          r.id,
          r.period,
          r.status,
          r.preparedBy,
          r.approvedBy || 'Pending',
          usd(r.totalNetPayoutCents),
          actionNode
        ]));
      }

      $('trialBalanceOutput').textContent = JSON.stringify(ascRes.trialBalance, null, 2);
      const ascBody = $('asc606Body');
      ascBody.replaceChildren();
      for (const s of ascRes.schedules || []) {
        ascBody.appendChild(makeRow([
          s.id,
          s.customerName,
          s.originPeriod,
          s.amortizationMonths + 'm',
          usd(s.capitalizedCents),
          usd(s.amortizedToDateCents),
          usd(s.unamortizedBalanceCents),
          s.status
        ]));
      }

      const dispBody = $('disputesBody');
      dispBody.replaceChildren();
      for (const d of dispRes.disputes || []) {
        dispBody.appendChild(makeRow([d.id, d.repName, d.period, d.severity, d.status, usd(d.adjustmentCents)]));
      }

      const vaultBody = $('vaultBody');
      vaultBody.replaceChildren();
      for (const v of vaultRes.documents || []) {
        vaultBody.appendChild(makeRow([v.id, v.title, v.kekId, v.legalHold ? 'LOCKED' : 'No']));
      }

      const portalsBody = $('portalsBody');
      portalsBody.replaceChildren();
      for (const p of portalsRes.portals || []) {
        portalsBody.appendChild(makeRow([p.slug, p.repName, p.repEmail, p.active ? 'Active' : 'Disabled']));
      }

      $('auditOutput').textContent = JSON.stringify(auditRes.verification, null, 2);
      setStatus('Connected to CommishForge (' + overview.workspace.companyName + ') — Period ' + state.period);
    } catch (err) {
      setStatus('Error: ' + err.message);
    }
  }

  // Navigation tabs
  document.querySelectorAll('.nav-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));
      document.querySelectorAll('.view-panel').forEach((p) => p.classList.remove('active'));
      btn.classList.add('active');
      const panel = $('view-' + btn.dataset.view);
      if (panel) panel.classList.add('active');
    });
  });

  $('connectBtn').addEventListener('click', () => {
    state.apiKey = $('apiKeyInput').value.trim();
    state.period = $('periodInput').value.trim() || '2026-12';
    refreshAll();
  });

  $('createPlanForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    const model = fd.get('model');
    const baseRateBps = Number(fd.get('baseRateBps'));
    const accelRateBps = Number(fd.get('accelRateBps'));
    const payload = {
      name: fd.get('name'),
      code: fd.get('code'),
      model,
      baseRateBps,
      clawbackWindowDays: Number(fd.get('clawbackWindowDays')),
      tiers: model === 'flat_rate' ? [] : [
        { label: 'Base (0-100%)', minAttainmentBps: 0, maxAttainmentBps: 10000, rateBps: baseRateBps },
        { label: 'Accelerator (100%+)', minAttainmentBps: 10000, maxAttainmentBps: null, rateBps: accelRateBps }
      ]
    };
    try {
      await api('/api/plans', { method: 'POST', body: payload });
      setStatus('Plan created successfully.');
      await refreshAll();
    } catch (err) {
      setStatus('Plan creation blocked: ' + err.message);
    }
  });

  $('ingestDealForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      await api('/api/deals', {
        method: 'POST',
        body: {
          customerName: fd.get('customerName'),
          period: state.period,
          acvCents: Number(fd.get('acvCents')),
          termMonths: Number(fd.get('termMonths')),
          repId: fd.get('repId'),
          isNewLogo: true
        }
      });
      setStatus('Deal booked & ASC 606 schedule capitalized.');
      await refreshAll();
    } catch (err) {
      setStatus('Deal booking failed: ' + err.message);
    }
  });

  $('simulateDealForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      const res = await api('/api/deals/simulate', {
        method: 'POST',
        body: {
          repId: fd.get('repId'),
          period: state.period,
          acvCents: Number(fd.get('acvCents')),
          termMonths: Number(fd.get('termMonths')),
          isNewLogo: true
        }
      });
      $('simOutput').textContent = JSON.stringify(res.simulation, null, 2);
    } catch (err) {
      $('simOutput').textContent = 'Simulation error: ' + err.message;
    }
  });

  $('generatePayrollForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      const res = await api('/api/payroll/runs', { method: 'POST', body: { period: fd.get('period') } });
      setStatus('Payroll run ' + res.run.id + ' generated.');
      await refreshAll();
    } catch (err) {
      setStatus('Payroll generation failed: ' + err.message);
    }
  });

  $('clawbackForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      await api('/api/clawbacks', {
        method: 'POST',
        body: {
          dealId: fd.get('dealId'),
          period: state.period,
          refundRatioBps: Number(fd.get('refundRatioBps')),
          reason: fd.get('reason')
        }
      });
      setStatus('Clawback recorded & ASC 606 unamortized asset reversed.');
      await refreshAll();
    } catch (err) {
      setStatus('Clawback failed: ' + err.message);
    }
  });

  $('amortizeForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      const res = await api('/api/asc606/amortize', { method: 'POST', body: { period: fd.get('period') } });
      setStatus('Posted ASC 606 amortization: ' + usd(res.totalAmortizedCents));
      await refreshAll();
    } catch (err) {
      setStatus('Amortization failed: ' + err.message);
    }
  });

  $('evalGateBtn').addEventListener('click', async () => {
    try {
      const res = await api('/api/gate/evaluate', { method: 'POST', body: { period: state.period } });
      $('gateOutput').textContent = JSON.stringify(res, null, 2);
    } catch (err) {
      $('gateOutput').textContent = 'Gate blocked: ' + err.message;
    }
  });

  $('sweepRadarBtn').addEventListener('click', async () => {
    try {
      const res = await api('/api/radar/sweep', { method: 'POST', body: { period: state.period } });
      $('gateOutput').textContent = JSON.stringify(res, null, 2);
    } catch (err) {
      $('gateOutput').textContent = 'Radar sweep error: ' + err.message;
    }
  });

  $('vaultStoreForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      await api('/api/vault/documents', {
        method: 'POST',
        body: { title: fd.get('title'), docType: 'comp_plan_pdf', content: fd.get('content') }
      });
      setStatus('Document encrypted with AES-256-GCM AAD.');
      await refreshAll();
    } catch (err) {
      setStatus('Vault store failed: ' + err.message);
    }
  });

  async function downloadEndpoint(path, filename) {
    try {
      const res = await fetch(path + '?period=' + encodeURIComponent(state.period), {
        headers: { Authorization: 'Bearer ' + state.apiKey }
      });
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      setStatus('Download failed: ' + err.message);
    }
  }

  $('downloadPayrollCsvBtn').addEventListener('click', () => downloadEndpoint('/api/exports/payroll.csv', 'commishforge-payroll.csv'));
  $('downloadAsc606CsvBtn').addEventListener('click', () => downloadEndpoint('/api/exports/asc606.csv', 'commishforge-asc606.csv'));
  $('downloadAuditPackBtn').addEventListener('click', () => downloadEndpoint('/api/exports/audit-pack.html', 'commishforge-audit-pack.html'));
})();
