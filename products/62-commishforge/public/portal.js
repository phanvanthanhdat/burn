'use strict';

(function () {
  const parts = window.location.pathname.split('/').filter(Boolean);
  const slug = parts[1] || '';
  let portalToken = '';

  function $(id) {
    return document.getElementById(id);
  }

  function usd(cents) {
    return '$' + (Number(cents || 0) / 100).toLocaleString('en-US', {
      minimumFractionDigits: 2,
      maximumFractionDigits: 2
    });
  }

  async function portalApi(subPath, options) {
    const opts = Object.assign({ method: 'GET' }, options || {});
    const headers = Object.assign({}, opts.headers || {});
    if (portalToken) headers['Authorization'] = 'Bearer ' + portalToken;
    if (opts.body && typeof opts.body !== 'string') {
      headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(opts.body);
    }
    const res = await fetch('/api/portal/' + encodeURIComponent(slug) + '/' + subPath, Object.assign({}, opts, { headers }));
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || ('HTTP ' + res.status));
    return data;
  }

  async function loadOverview() {
    const data = await portalApi('overview');
    const grid = $('portalKpis');
    grid.replaceChildren();
    const kpis = [
      ['Sales Rep', data.rep.fullName],
      ['Period Quota', usd(data.rep.periodQuotaCents)],
      ['Attainment', ((data.summary.attainmentBps || 0) / 100).toFixed(1) + '%'],
      ['Earned Comm', usd(data.summary.earnedCommissionCents)],
      ['Draw Balance', usd(data.rep.recoverableDrawBalanceCents)]
    ];
    for (const [label, val] of kpis) {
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

    const tbody = $('portalStmtBody');
    tbody.replaceChildren();
    for (const s of data.statements || []) {
      const tr = document.createElement('tr');
      for (const val of [
        s.period,
        usd(s.creditedAcvCents),
        (s.attainmentBps / 100).toFixed(1) + '%',
        usd(s.grossCommissionCents),
        usd(s.periodClawbackCents),
        usd(s.netPayoutCents),
        s.certId
      ]) {
        const td = document.createElement('td');
        td.textContent = val;
        tr.appendChild(td);
      }
      tbody.appendChild(tr);
    }
  }

  $('portalPinForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const auth = await portalApi('auth', { method: 'POST', body: { pin: $('portalPinInput').value } });
      portalToken = auth.token;
      $('portalLoginCard').classList.add('hidden');
      $('portalWorkspace').classList.remove('hidden');
      await loadOverview();
    } catch (err) {
      $('portalError').textContent = err.message;
    }
  });

  $('portalSimForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const res = await portalApi('simulate', {
        method: 'POST',
        body: {
          period: '2026-12',
          acvCents: Number($('portalSimAcv').value),
          termMonths: Number($('portalSimTerm').value),
          isNewLogo: true
        }
      });
      $('portalSimOut').textContent = JSON.stringify(res.simulation, null, 2);
    } catch (err) {
      $('portalSimOut').textContent = 'Error: ' + err.message;
    }
  });

  $('portalAckBtn').addEventListener('click', async () => {
    try {
      const res = await portalApi('acknowledge', { method: 'POST', body: {} });
      $('portalSimOut').textContent = 'Plan Acknowledged! Certificate: ' + res.acknowledgment.certId;
    } catch (err) {
      $('portalSimOut').textContent = 'Error: ' + err.message;
    }
  });

  $('portalLogoutBtn').addEventListener('click', async () => {
    try {
      await portalApi('revoke', { method: 'POST', body: {} });
    } catch {
      // ignore
    }
    portalToken = '';
    $('portalWorkspace').classList.add('hidden');
    $('portalLoginCard').classList.remove('hidden');
  });
})();
