'use strict';

(function () {
  const portalState = {
    token: null,
    partnerId: null,
    period: '2026-Q4',
  };

  function $(id) {
    return document.getElementById(id);
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function fmtMoney(cents, currency) {
    const n = Number(cents || 0) / 100;
    return `${currency || 'USD'} ${n.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
  }

  function showToast(msg, isError) {
    const t = $('portalToast');
    t.textContent = msg;
    t.className = isError ? 'toast error' : 'toast';
    setTimeout(() => {
      t.className = 'toast hidden';
    }, 4500);
  }

  async function portalApi(path, opts) {
    const o = opts || {};
    const headers = Object.assign({}, o.headers || {});
    if (portalState.token) headers['X-Portal-Token'] = portalState.token;
    if (o.body) headers['Content-Type'] = 'application/json';
    const res = await fetch(path, {
      method: o.method || 'GET',
      headers,
      body: o.body ? JSON.stringify(o.body) : undefined,
    });
    const data = await res.json();
    if (!res.ok) throw new Error(`${data.error || res.status}: ${data.message || 'Request failed'}`);
    return data;
  }

  async function loadSummary() {
    const data = await portalApi(`/api/portal/summary?period=${encodeURIComponent(portalState.period)}`);
    const acc = data.accrual;
    const cur = (data.partner && data.partner.currency) || 'USD';

    const kpis = $('portalKpis');
    kpis.replaceChildren(
      kpiCard('Eligible Volume', fmtMoney(acc.totalEligibleVolumeCents, cur)),
      kpiCard('Earned Volume Rebate', fmtMoney(acc.totalGrossRebateCents, cur)),
      kpiCard('Approved MDF Co-Op', fmtMoney(acc.approvedMdfCents, cur)),
      kpiCard('Approved SPA Billbacks', fmtMoney(acc.approvedSpaCents, cur))
    );

    const progList = $('tierProgressList');
    progList.replaceChildren();
    for (const pc of acc.programCalculations || []) {
      const box = el('div', 'kpi-card');
      box.appendChild(el('div', 'kpi-label', `${pc.agreementName} (${pc.rebateType})`));
      const detail = pc.nextTier
        ? `Current: ${fmtMoney(pc.netEligibleVolumeCents, cur)} | Need ${fmtMoney(pc.amountToNextTierCents, cur)} more for ${pc.nextTier.label} (+${fmtMoney(pc.cliffJumpPreviewCents, cur)} jump)`
        : `Top tier reached (${(pc.effectiveRateBps / 100).toFixed(2)}% effective)`;
      box.appendChild(el('div', '', detail));
      progList.appendChild(box);
    }

    const sel = $('portalMdfBudget');
    sel.replaceChildren();
    for (const b of data.mdfBudgets || []) {
      const opt = document.createElement('option');
      opt.value = b.id;
      opt.textContent = `${b.id} — Remaining ${fmtMoney(b.remainingCents, b.currency)}`;
      sel.appendChild(opt);
    }

    const sBody = $('portalSettlementsBody');
    sBody.replaceChildren();
    for (const s of data.settlements || []) {
      const tr = el('tr');
      tr.appendChild(el('td', '', s.id));
      tr.appendChild(el('td', '', s.period));
      tr.appendChild(el('td', '', fmtMoney(s.volumeRebateCents, s.currency)));
      tr.appendChild(el('td', '', fmtMoney(s.mdfReimbursementCents + s.spaBillbackCents, s.currency)));
      tr.appendChild(el('td', '', fmtMoney(s.netPayableCents, s.currency)));
      tr.appendChild(el('td', '', s.status));
      sBody.appendChild(tr);
    }
  }

  function kpiCard(label, val) {
    const c = el('div', 'kpi-card');
    c.appendChild(el('div', 'kpi-label', label));
    c.appendChild(el('div', 'kpi-value', val));
    return c;
  }

  document.addEventListener('DOMContentLoaded', () => {
    $('portalLoginForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const res = await portalApi('/api/portal/auth', {
          method: 'POST',
          body: {
            inviteCode: $('inviteCodeInput').value,
            pin: $('pinInput').value,
          },
        });
        portalState.token = res.token;
        portalState.partnerId = res.partnerId;
        $('portalPartnerBadge').textContent = `${res.partnerName} (Verified RFPP1)`;
        $('portalPartnerBadge').className = 'status-pill status-ok';
        $('loginCard').classList.add('hidden');
        $('portalDashboard').classList.remove('hidden');
        await loadSummary();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $('portalMdfForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await portalApi('/api/portal/mdf-claims', {
          method: 'POST',
          body: {
            budgetId: $('portalMdfBudget').value,
            activityName: $('portalMdfActivity').value,
            category: $('portalMdfCategory').value,
            vendorInvoiceNumber: $('portalMdfInvoice').value,
            spendCents: Math.round(Number($('portalMdfSpend').value || 0) * 100),
            proofSummary: $('portalMdfProof').value,
          },
        });
        showToast('MDF claim submitted for Dual-Control review');
        await loadSummary();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $('portalDisputeForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await portalApi('/api/portal/disputes', {
          method: 'POST',
          body: {
            period: portalState.period,
            category: $('portalDisputeCat').value,
            reason: $('portalDisputeReason').value,
          },
        });
        showToast('Dispute filed and linked to settlement gate');
        $('portalDisputeReason').value = '';
        await loadSummary();
      } catch (err) {
        showToast(err.message, true);
      }
    });
  });
})();
