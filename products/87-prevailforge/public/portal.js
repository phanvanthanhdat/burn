'use strict';

(function () {
  let portalToken = null;
  const toastEl = document.getElementById('toast');

  function showToast(msg) {
    toastEl.textContent = msg;
    toastEl.classList.add('show');
    setTimeout(() => toastEl.classList.remove('show'), 3200);
  }

  function td(text) {
    const cell = document.createElement('td');
    cell.textContent = String(text ?? '');
    return cell;
  }

  async function portalApi(method, route, body) {
    const headers = {};
    if (portalToken) headers.Authorization = `Bearer ${portalToken}`;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(route, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.message || data.error || `HTTP ${res.status}`);
    return data;
  }

  async function loadSummary() {
    const data = await portalApi('GET', '/api/portal/summary');
    document.getElementById('portalHeader').textContent = `${data.subcontractorName} — ${data.project?.projectCode || ''}`;
    const meta = document.getElementById('portalMeta');
    meta.textContent = `Regime: ${data.project?.regimeCode || 'N/A'} | WD: ${data.wageDetermination?.wdNumber || 'N/A'} | Draw Gate: ${data.gateDecision}`;

    const tbody = document.getElementById('portalPayrollsBody');
    tbody.replaceChildren();
    for (const p of data.payrolls || []) {
      const tr = document.createElement('tr');
      tr.append(
        td(p.id),
        td(p.weekEndingDate),
        td(p.status),
        td(p.totals?.totalHoursH || '0'),
        td(p.totals?.totalUnderpaymentCents || '0')
      );
      tbody.append(tr);
    }
  }

  document.getElementById('portalAuthForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      const res = await portalApi('POST', '/api/portal/auth', {
        inviteId: fd.get('inviteId'),
        pin: fd.get('pin'),
      });
      portalToken = res.token;
      document.getElementById('portalLoginCard').classList.add('hidden');
      document.getElementById('portalWorkspace').classList.remove('hidden');
      await loadSummary();
      showToast('Subcontractor portal unlocked');
    } catch (e) {
      showToast(e.message);
    }
  });

  document.getElementById('portalSubmitForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    const noWork = fd.get('noWorkPerformed') === 'true';
    try {
      await portalApi('POST', '/api/portal/payrolls', {
        weekEndingDate: fd.get('weekEndingDate'),
        noWorkPerformed: noWork,
        statementOfComplianceSigned: true,
        lines: noWork
          ? []
          : [
              {
                workerId: `P-${Date.now().toString().slice(-4)}`,
                workerName: fd.get('workerName'),
                craftCode: fd.get('craftCode'),
                straightHoursH: Number(fd.get('straightHoursH')),
                otHoursH: 0,
                dtHoursH: 0,
                paidBaseRateCents: Number(fd.get('paidBaseRateCents')),
                paidBonaFideFringeCents: Number(fd.get('paidBonaFideFringeCents')),
                paidCashInLieuCents: 0,
              },
            ],
      });
      showToast('Weekly WH-347 submitted');
      await loadSummary();
    } catch (e) {
      showToast(e.message);
    }
  });
})();
