(function () {
  'use strict';

  const DEFAULT_KEY = 'af_adm_demo_affiliateforge_admin_key_2026';
  let apiKey = localStorage.getItem('affiliateforge_api_key') || DEFAULT_KEY;
  let currentProgramId = '';
  let sseSource = null;
  let cachedPrograms = [];
  let cachedPartners = [];

  const $ = (id) => document.getElementById(id);

  function esc(v) {
    return String(v ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function fmtMoney(cents, cur = 'USD') {
    const n = Number(cents || 0) / 100;
    const sym = cur === 'EUR' ? '€' : cur === 'GBP' ? '£' : '$';
    return `${n < 0 ? '-' : ''}${sym}${Math.abs(n).toFixed(2)}`;
  }

  function toast(msg) {
    const el = $('toast');
    el.textContent = msg;
    el.style.display = 'block';
    clearTimeout(toast._t);
    toast._t = setTimeout(() => { el.style.display = 'none'; }, 3500);
  }

  function statusBadge(status) {
    const map = {
      active: 'green',
      paid: 'green',
      approved: 'green',
      approved_override: 'green',
      delivered: 'green',
      pending: 'amber',
      processing: 'blue',
      review: 'amber',
      open: 'red',
      quarantined: 'red',
      quarantine: 'red',
      confirmed_fraud: 'red',
      suspended: 'red',
      rejected: 'red',
      voided: 'muted',
      failed: 'red'
    };
    return `<span class="badge ${map[status] || 'muted'}">${esc(status)}</span>`;
  }

  async function api(path, opts = {}) {
    const res = await fetch(path, {
      ...opts,
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${apiKey}`,
        ...(opts.headers || {})
      }
    });
    const text = await res.text();
    let data;
    try { data = JSON.parse(text); } catch { data = { ok: res.ok, raw: text }; }
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  function openExport(path) {
    const sep = path.includes('?') ? '&' : '?';
    window.open(`${path}${sep}apiKey=${encodeURIComponent(apiKey)}`, '_blank');
  }

  function connectSse() {
    if (sseSource) sseSource.close();
    const q = new URLSearchParams({ apiKey });
    if (currentProgramId) q.set('programId', currentProgramId);
    sseSource = new EventSource(`/api/stream?${q.toString()}`);
    sseSource.addEventListener('connected', () => {
      $('sseStatus').textContent = 'SSE: Connected (Live)';
      $('sseStatus').style.color = '#6ee7b7';
    });
    const events = [
      'click.recorded',
      'referral.attributed',
      'conversion.created',
      'commission.matured',
      'commission.clawed_back',
      'fraud.flagged',
      'payout.created',
      'payout.paid',
      'partner.approved'
    ];
    for (const ev of events) {
      sseSource.addEventListener(ev, (e) => {
        const box = $('liveFeed');
        const line = `[${new Date().toLocaleTimeString()}] ${ev}: ${e.data}`;
        box.textContent = box.textContent === 'Waiting for events...' ? line : `${line}\n${box.textContent}`;
        loadAll();
      });
    }
    sseSource.onerror = () => {
      $('sseStatus').textContent = 'SSE: Reconnecting...';
      $('sseStatus').style.color = '#fcd34d';
    };
  }

  async function loadAll() {
    const pQuery = currentProgramId ? `?programId=${encodeURIComponent(currentProgramId)}` : '';
    try {
      const [analyticsRes, programsRes, partnersRes, commRes, fraudRes, payoutsRes, ledgerRes, whRes, keysRes, auditRes] = await Promise.all([
        api(`/api/analytics${pQuery}`),
        api('/api/programs'),
        api(`/api/partners${pQuery}`),
        api(`/api/commissions${pQuery}`),
        api('/api/fraud-alerts'),
        api('/api/payouts'),
        api(`/api/ledger${pQuery}`),
        api('/api/webhooks'),
        api('/api/api-keys').catch(() => ({ apiKeys: [] })),
        api('/api/audit')
      ]);

      cachedPrograms = programsRes.programs || [];
      cachedPartners = partnersRes.partners || [];

      renderProgramSelectors();
      renderDashboard(analyticsRes.analytics);
      renderPrograms();
      renderPartners();
      renderCommissions(commRes.commissions || []);
      renderFraud(fraudRes.fraudAlerts || []);
      renderPayouts(payoutsRes.payouts || []);
      renderLedger(ledgerRes.entries || []);
      renderWebhooks(whRes.webhooks || []);
      renderApiKeys(keysRes.apiKeys || []);
      renderAudit(auditRes.auditLog || []);
      await loadPayoutPreview();
    } catch (err) {
      toast(`Error: ${err.message}`);
    }
  }

  function renderProgramSelectors() {
    const filter = $('programFilter');
    const prevVal = filter.value || currentProgramId;
    filter.innerHTML = '<option value="">All Programs</option>' + cachedPrograms.map((p) => `<option value="${esc(p.id)}">${esc(p.name)}</option>`).join('');
    filter.value = prevVal;

    const opts = cachedPrograms.map((p) => `<option value="${esc(p.id)}">${esc(p.name)}</option>`).join('');
    $('partnerProgramSelect').innerHTML = opts;
    $('convProgramSelect').innerHTML = opts;

    $('adjPartnerSelect').innerHTML = cachedPartners.map((p) => `<option value="${esc(p.id)}">${esc(p.name)} (${esc(p.code)})</option>`).join('');
  }

  function renderDashboard(analytics) {
    const s = analytics.summary;
    $('navFraudCount').textContent = String(s.openFraudAlerts);
    $('ledgerBadge').textContent = s.ledgerBalanced ? 'Trial Balance: ZERO DRIFT' : 'Trial Balance: DRIFT ALERT';
    $('ledgerBadge').style.color = s.ledgerBalanced ? '#6ee7b7' : '#fca5a5';

    const kpis = [
      { label: 'Net Referred Revenue', value: fmtMoney(s.netRevenueCents), sub: `${s.conversionsCount} conversions (${fmtMoney(s.refundedRevenueCents)} refunded)` },
      { label: 'Approved Payable', value: fmtMoney(s.approvedPayableCents), sub: `${fmtMoney(s.pendingLiabilityCents)} in holdback` },
      { label: 'Total Paid Out', value: fmtMoney(s.paidOutCents), sub: `${fmtMoney(s.clawedBackCents)} clawed back` },
      { label: 'Fraud Savings Protected', value: fmtMoney(s.fraudSavingsCents), sub: `${s.openFraudAlerts} open quarantine alerts` },
      { label: 'Human Clicks', value: String(s.humanClicks), sub: `${s.botClicksFiltered} bot clicks filtered` },
      { label: 'Funnel Conversion', value: `${s.clickToLeadRatePct}% / ${s.leadToPaidRatePct}%`, sub: `EPC: ${fmtMoney(s.epcCents)}` },
      { label: 'Active Partners', value: String(s.activePartners), sub: `${s.pendingPartnerApplications} pending approval` },
      { label: 'Effective Comm. Ratio', value: `${s.effectiveCommissionRatePct}%`, sub: s.ledgerBalanced ? 'Double-entry verified' : 'Check ledger' }
    ];
    $('kpiGrid').innerHTML = kpis
      .map((k) => `<div class="card kpi-card"><div class="label">${esc(k.label)}</div><div class="value">${esc(k.value)}</div><div class="sub">${esc(k.sub)}</div></div>`)
      .join('');

    $('leaderboardBody').innerHTML = (analytics.leaderboard || [])
      .map(
        (p) => `<tr>
          <td><strong>${esc(p.name)}</strong><br><span class="mono" style="color:var(--muted)">${esc(p.code)}</span></td>
          <td>${statusBadge('active')} ${esc(p.tierName)}</td>
          <td class="num">${p.humanClicks}</td>
          <td class="num">${p.conversions}</td>
          <td class="num">${fmtMoney(p.netRevenueCents)}</td>
          <td class="num">${fmtMoney(p.availableForPayoutCents)}</td>
        </tr>`
      )
      .join('') || '<tr><td colspan="6">No partner activity yet.</td></tr>';

    $('subIdBody').innerHTML = (analytics.subIdCampaigns || [])
      .map(
        (row) => `<tr>
          <td class="mono">${esc(row.partnerCode)}</td>
          <td class="mono">${esc(row.subId)}</td>
          <td class="num">${row.clicks}</td>
          <td class="num">${row.leads}</td>
          <td class="num">${fmtMoney(row.revenueCents)}</td>
        </tr>`
      )
      .join('') || '<tr><td colspan="5">No Sub-ID campaigns yet.</td></tr>';
  }

  function renderPrograms() {
    const origin = window.location.origin;
    $('programsList').innerHTML = cachedPrograms
      .map((p) => {
        const rateStr = p.commissionType === 'flat' ? `${fmtMoney(p.defaultFlatCents, p.currency)} flat` : `${(p.defaultCommissionBps / 100).toFixed(1)}%`;
        const snippet = `<script src="${origin}/widget/${p.key}.js" async></script>`;
        return `<div class="card" style="background:var(--panel-2);">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
            <div>
              <strong>${esc(p.name)}</strong> <span class="mono" style="color:var(--muted)">(${esc(p.key)})</span>
              <div style="font-size:12px;color:var(--muted);margin-top:4px;">
                Rate: ${esc(rateStr)} | Recurring: ${p.recurringMonths === 0 ? 'Lifetime' : `${p.recurringMonths} mo`} | Cookie: ${p.cookieWindowDays}d | Holdback: ${p.holdbackDays}d | Min Payout: ${fmtMoney(p.minPayoutCents, p.currency)} | Tier-2 Override: ${(Number(p.tier2OverrideBps || 0) / 100).toFixed(1)}% | Model: ${esc(p.attributionModel)}
              </div>
            </div>
            ${statusBadge(p.status)}
          </div>
          <div class="code-box" style="margin-top:10px;">${esc(snippet)}</div>
        </div>`;
      })
      .join('');
  }

  function renderPartners() {
    $('partnersBody').innerHTML = cachedPartners
      .map((p) => {
        const coupons = (p.promoCodes || []).join(', ') || '—';
        const approveBtn = p.status === 'pending' ? `<button class="sm success" data-approve-partner="${esc(p.id)}">Approve</button>` : '';
        return `<tr>
          <td><strong>${esc(p.name)}</strong><br><span style="font-size:12px;color:var(--muted)">${esc(p.email)}</span></td>
          <td class="mono">${esc(p.code)}<br><span style="color:var(--muted)">${esc(coupons)}</span></td>
          <td>${statusBadge(p.status)}<br><span style="font-size:12px;color:var(--muted)">${esc(p.tier ? p.tier.tierName : p.tierName)}</span></td>
          <td class="num">${fmtMoney(p.balance ? p.balance.pendingCents : 0)}</td>
          <td class="num">${fmtMoney(p.balance ? p.balance.availableForPayoutCents : 0)}${p.balance && p.balance.carryForwardDeficitCents > 0 ? `<br><span style="color:#fca5a5;font-size:11px;">Deficit: -${fmtMoney(p.balance.carryForwardDeficitCents)}</span>` : ''}</td>
          <td class="num">${fmtMoney(p.balance ? p.balance.paidCents : 0)}</td>
          <td style="display:flex;gap:6px;flex-wrap:wrap;">
            ${approveBtn}
            <button class="sm secondary" data-portal-link="${esc(p.id)}">Portal Link</button>
            <button class="sm secondary" data-partner-stmt="${esc(p.id)}">A4 Statement</button>
          </td>
        </tr>`;
      })
      .join('');
  }

  function renderCommissions(list) {
    const pMap = Object.fromEntries(cachedPartners.map((p) => [p.id, p]));
    $('commissionsBody').innerHTML = list
      .slice(0, 50)
      .map((c) => {
        const p = pMap[c.partnerId];
        return `<tr>
          <td class="mono">${esc(c.externalOrderId)}</td>
          <td>${esc(p ? p.name : c.partnerId)}</td>
          <td>${esc(c.kind)} / ${esc(c.tierName)}</td>
          <td class="num">${fmtMoney(c.grossRevenueCents, c.currency)}</td>
          <td class="num">${fmtMoney(c.amountCents, c.currency)}</td>
          <td class="num">${fmtMoney(c.clawedBackCents, c.currency)}</td>
          <td>${statusBadge(c.status)}</td>
          <td class="mono">${esc((c.availableAt || '').slice(0, 10))}</td>
        </tr>`;
      })
      .join('') || '<tr><td colspan="8">No commissions recorded.</td></tr>';
  }

  function renderFraud(alerts) {
    const pMap = Object.fromEntries(cachedPartners.map((p) => [p.id, p]));
    $('fraudBody').innerHTML = alerts
      .map((a) => {
        const p = pMap[a.partnerId];
        const sigText = (a.signals || []).map((s) => `${s.code}: ${s.message}`).join('; ');
        const actions =
          a.status === 'open'
            ? `<button class="sm danger" data-fraud-confirm="${esc(a.id)}">Confirm Fraud</button> <button class="sm success" data-fraud-override="${esc(a.id)}">Approve Override</button>`
            : statusBadge(a.status);
        return `<tr>
          <td class="mono">${esc(a.id)}</td>
          <td>${esc(p ? p.name : a.partnerId)}</td>
          <td><strong>${a.riskScore}/100</strong></td>
          <td>${statusBadge(a.decision)}</td>
          <td style="font-size:12px;">${esc(sigText)}</td>
          <td class="num">${fmtMoney(a.protectedCommissionCents, a.currency)}</td>
          <td>${actions}</td>
        </tr>`;
      })
      .join('') || '<tr><td colspan="7">No fraud alerts detected.</td></tr>';
  }

  async function loadPayoutPreview() {
    const targetProg = currentProgramId || (cachedPrograms[0] && cachedPrograms[0].id);
    if (!targetProg) return;
    const res = await api(`/api/payouts/preview?programId=${encodeURIComponent(targetProg)}`);
    const pv = res.preview;
    $('payoutPreviewBox').innerHTML = `
      <div>Eligible Partners: <strong>${pv.eligibleCount}</strong> | Total Ready: <strong>${fmtMoney(pv.totalPayoutCents, pv.currency)}</strong> (Min threshold: ${fmtMoney(pv.minPayoutCents, pv.currency)})</div>
      <div style="margin-top:8px;">
        ${(pv.eligible || []).map((e) => `<div>• ${esc(e.partnerName)} (${esc(e.payoutMethod)}): <strong>${fmtMoney(e.amountCents, e.currency)}</strong></div>`).join('') || '<div>No partners currently above minimum payout threshold.</div>'}
      </div>
    `;
  }

  function renderPayouts(batches) {
    $('payoutsBody').innerHTML = batches
      .map((b) => {
        const settleBtn = b.status === 'processing' ? `<button class="sm success" data-settle-batch="${esc(b.id)}">Mark Paid</button> <button class="sm danger" data-void-batch="${esc(b.id)}">Void</button>` : '';
        return `<tr>
          <td class="mono">${esc(b.id)}</td>
          <td>${b.partnerCount} partners</td>
          <td class="num">${fmtMoney(b.totalAmountCents, b.currency)}</td>
          <td>${statusBadge(b.status)}</td>
          <td class="mono">${esc(b.externalReference || '—')}</td>
          <td style="display:flex;gap:6px;flex-wrap:wrap;">
            ${settleBtn}
            <button class="sm secondary" data-export-batch="${esc(b.id)}">Mass-Pay CSV</button>
          </td>
        </tr>`;
      })
      .join('') || '<tr><td colspan="6">No payout batches yet.</td></tr>';
  }

  function renderLedger(entries) {
    $('ledgerBody').innerHTML = entries
      .slice(0, 40)
      .map((e) => {
        const lines = (e.lines || []).map((l) => `${l.account}: ${l.debitCents > 0 ? `Dr ${fmtMoney(l.debitCents, e.currency)}` : `Cr ${fmtMoney(l.creditCents, e.currency)}`}`).join(' | ');
        return `<tr>
          <td class="mono">#${e.seq}</td>
          <td class="mono">${esc(e.type)}</td>
          <td>${esc(e.memo)}</td>
          <td class="mono" style="font-size:11px;">${esc(lines)}</td>
          <td class="num">${fmtMoney(e.totalDebitCents, e.currency)}</td>
          <td class="mono">${esc(e.hash.slice(0, 14))}</td>
        </tr>`;
      })
      .join('');
  }

  function renderWebhooks(list) {
    $('webhooksBody').innerHTML = list
      .map(
        (w) => `<tr>
          <td><strong>${esc(w.name)}</strong><br><span class="mono" style="color:var(--muted)">${esc(w.url)}</span></td>
          <td class="mono">${esc(w.secretPrefix || '')}${w.hasPreviousSecret ? ' <span class="badge blue">dual</span>' : ''}</td>
          <td>${statusBadge(w.lastStatus || 'idle')}</td>
          <td style="display:flex;gap:4px;">
            <button class="sm secondary" data-wh-rotate="${esc(w.id)}">Rotate</button>
            <button class="sm secondary" data-wh-test="${esc(w.id)}">Ping</button>
            <button class="sm danger" data-wh-del="${esc(w.id)}">Del</button>
          </td>
        </tr>`
      )
      .join('');
  }

  function renderApiKeys(list) {
    $('apiKeysBody').innerHTML = list
      .map(
        (k) => `<tr>
          <td>${esc(k.name)}</td>
          <td class="mono">${esc(k.role)}</td>
          <td class="mono">${esc(k.prefix)}...</td>
          <td>${statusBadge(k.active ? 'active' : 'voided')}</td>
          <td>${k.active ? `<button class="sm danger" data-key-del="${esc(k.id)}">Revoke</button>` : '—'}</td>
        </tr>`
      )
      .join('');
  }

  function renderAudit(list) {
    $('auditBody').innerHTML = list
      .slice(0, 40)
      .map(
        (a) => `<tr>
          <td class="mono">#${a.seq}</td>
          <td class="mono">${esc(a.ts.slice(0, 19))}</td>
          <td>${esc(a.actor)}</td>
          <td class="mono">${esc(a.action)}</td>
          <td class="mono">${esc(a.resourceType)}:${esc(a.resourceId || '')}</td>
          <td class="mono">${esc(a.hash.slice(0, 14))}</td>
        </tr>`
      )
      .join('');
  }

  // Event Wiring
  document.querySelectorAll('.nav-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));
      document.querySelectorAll('.view').forEach((v) => v.classList.remove('active'));
      btn.classList.add('active');
      $(`view-${btn.dataset.view}`).classList.add('active');
      $('viewTitle').textContent = btn.textContent.replace(/\d+$/, '').trim();
    });
  });

  $('apiKeyInput').value = apiKey;
  $('saveKeyBtn').addEventListener('click', () => {
    apiKey = $('apiKeyInput').value.trim() || DEFAULT_KEY;
    localStorage.setItem('affiliateforge_api_key', apiKey);
    connectSse();
    loadAll();
    toast('API key updated');
  });
  $('refreshBtn').addEventListener('click', () => loadAll());
  $('programFilter').addEventListener('change', (e) => {
    currentProgramId = e.target.value;
    connectSse();
    loadAll();
  });

  $('matureNowBtn').addEventListener('click', async () => {
    try {
      const res = await api('/api/commissions/mature', { method: 'POST', body: JSON.stringify({ programId: currentProgramId || undefined }) });
      toast(`Matured ${res.maturedCount} commissions (${fmtMoney(res.totalMaturedCents)})`);
      loadAll();
    } catch (err) { toast(err.message); }
  });

  $('createProgramForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await api('/api/programs', {
        method: 'POST',
        body: JSON.stringify({
          name: fd.get('name'),
          key: fd.get('key'),
          landingUrl: fd.get('landingUrl'),
          commissionType: fd.get('commissionType'),
          defaultCommissionBps: Math.round(Number(fd.get('commissionPct') || 0) * 100),
          defaultFlatCents: Math.round(Number(fd.get('flatDollars') || 0) * 100),
          recurringMonths: Number(fd.get('recurringMonths') || 0),
          cookieWindowDays: Number(fd.get('cookieWindowDays') || 60),
          holdbackDays: Number(fd.get('holdbackDays') || 30),
          minPayoutCents: Math.round(Number(fd.get('minPayoutDollars') || 50) * 100),
          tier2OverrideBps: Math.round(Number(fd.get('tier2Pct') || 0) * 100),
          attributionModel: fd.get('attributionModel')
        })
      });
      e.target.reset();
      toast('Affiliate program created');
      loadAll();
    } catch (err) { toast(err.message); }
  });

  $('createPartnerForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const promo = String(fd.get('promoCode') || '').trim();
    try {
      await api('/api/partners', {
        method: 'POST',
        body: JSON.stringify({
          programId: fd.get('programId'),
          name: fd.get('name'),
          email: fd.get('email'),
          code: fd.get('code'),
          promoCodes: promo ? [promo] : [],
          payoutMethod: fd.get('payoutMethod'),
          payoutDestination: fd.get('payoutDestination') || fd.get('email'),
          portalPin: fd.get('portalPin') || undefined
        })
      });
      e.target.reset();
      toast('Partner added');
      loadAll();
    } catch (err) { toast(err.message); }
  });

  $('recordConversionForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      const res = await api('/api/conversions', {
        method: 'POST',
        body: JSON.stringify({
          programId: fd.get('programId'),
          externalOrderId: fd.get('externalOrderId'),
          customerEmail: fd.get('customerEmail'),
          amountCents: Math.round(Number(fd.get('amountDollars')) * 100),
          partnerCode: fd.get('partnerCode') || undefined,
          couponCode: fd.get('couponCode') || undefined
        })
      });
      toast(`Conversion recorded (${res.commissions.length} commission(s))`);
      loadAll();
    } catch (err) { toast(err.message); }
  });

  $('recordRefundForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const dollars = fd.get('refundDollars');
    try {
      const res = await api('/api/refunds', {
        method: 'POST',
        body: JSON.stringify({
          externalOrderId: fd.get('externalOrderId'),
          refundAmountCents: dollars ? Math.round(Number(dollars) * 100) : undefined,
          reason: fd.get('reason')
        })
      });
      toast(`Refund processed (${res.clawbacks.length} clawback(s))`);
      loadAll();
    } catch (err) { toast(err.message); }
  });

  $('createPayoutBtn').addEventListener('click', async () => {
    const targetProg = currentProgramId || (cachedPrograms[0] && cachedPrograms[0].id);
    try {
      const res = await api('/api/payouts', { method: 'POST', body: JSON.stringify({ programId: targetProg }) });
      toast(`Created payout batch ${res.batch.id}`);
      loadAll();
    } catch (err) { toast(err.message); }
  });

  $('adjustmentForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await api('/api/ledger/adjustments', {
        method: 'POST',
        body: JSON.stringify({
          partnerId: fd.get('partnerId'),
          amountCents: Math.round(Number(fd.get('amountDollars')) * 100),
          memo: fd.get('memo')
        })
      });
      e.target.reset();
      toast('Balanced ledger adjustment posted');
      loadAll();
    } catch (err) { toast(err.message); }
  });

  $('verifyLedgerBtn').addEventListener('click', async () => {
    const res = await api('/api/ledger/verify');
    const v = res.verification;
    toast(`Ledger ${v.valid ? 'VALID' : 'INVALID'} (${v.checked} entries, Drift: ${v.trialBalance ? v.trialBalance.driftCents : '?'}c)`);
  });

  $('verifyAuditBtn').addEventListener('click', async () => {
    const res = await api('/api/audit/verify');
    toast(`Audit Chain ${res.verification.valid ? 'VALID' : 'BROKEN'} (${res.verification.checked} entries)`);
  });

  $('createWebhookForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await api('/api/webhooks', { method: 'POST', body: JSON.stringify({ name: fd.get('name'), url: fd.get('url'), events: ['*'] }) });
      e.target.reset();
      toast('Webhook created');
      loadAll();
    } catch (err) { toast(err.message); }
  });

  $('createKeyForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      const res = await api('/api/api-keys', { method: 'POST', body: JSON.stringify({ name: fd.get('name'), role: fd.get('role') }) });
      const out = $('newKeyOutput');
      out.style.display = 'block';
      out.textContent = `Copy now (shown once): ${res.rawKey}`;
      e.target.reset();
      loadAll();
    } catch (err) { toast(err.message); }
  });

  $('exportCommCsvBtn').addEventListener('click', () => openExport('/api/exports/commissions.csv'));
  $('exportAuditCsvBtn').addEventListener('click', () => openExport('/api/exports/audit.csv'));
  $('exportExecHtmlBtn').addEventListener('click', () => openExport('/api/exports/executive-report.html'));
  $('exportForensicBtn').addEventListener('click', () => openExport('/api/exports/forensic-bundle.json'));

  document.body.addEventListener('click', async (e) => {
    const btn = e.target.closest('button');
    if (!btn) return;
    try {
      if (btn.dataset.approvePartner) {
        await api(`/api/partners/${btn.dataset.approvePartner}`, { method: 'PATCH', body: JSON.stringify({ status: 'active' }) });
        toast('Partner approved');
        loadAll();
      } else if (btn.dataset.portalLink) {
        const res = await api(`/api/partners/${btn.dataset.portalLink}/portal-link`, { method: 'POST', body: JSON.stringify({ ttlDays: 30 }) });
        const box = $('portalLinkOutput');
        box.style.display = 'block';
        box.textContent = `Partner Portal URL: ${window.location.origin}${res.portalPath}  (JTI: ${res.jti})`;
        toast('Magic Portal link generated');
      } else if (btn.dataset.partnerStmt) {
        openExport(`/api/partners/${btn.dataset.partnerStmt}/statement.html`);
      } else if (btn.dataset.fraudConfirm) {
        await api(`/api/fraud-alerts/${btn.dataset.fraudConfirm}/resolve`, { method: 'POST', body: JSON.stringify({ action: 'confirm_fraud', note: 'Confirmed self-referral/abuse' }) });
        toast('Fraud confirmed — commission voided');
        loadAll();
      } else if (btn.dataset.fraudOverride) {
        await api(`/api/fraud-alerts/${btn.dataset.fraudOverride}/resolve`, { method: 'POST', body: JSON.stringify({ action: 'approve_override', note: 'Verified legitimate referral' }) });
        toast('Fraud alert overridden — commission released');
        loadAll();
      } else if (btn.dataset.settleBatch) {
        await api(`/api/payouts/${btn.dataset.settleBatch}/settle`, { method: 'POST', body: JSON.stringify({}) });
        toast('Payout batch settled & ledger posted');
        loadAll();
      } else if (btn.dataset.voidBatch) {
        await api(`/api/payouts/${btn.dataset.voidBatch}/void`, { method: 'POST', body: JSON.stringify({ reason: 'Voided from studio' }) });
        toast('Payout batch voided');
        loadAll();
      } else if (btn.dataset.exportBatch) {
        openExport(`/api/payouts/${btn.dataset.exportBatch}/export.csv`);
      } else if (btn.dataset.whRotate) {
        await api(`/api/webhooks/${btn.dataset.whRotate}/rotate-secret`, { method: 'POST', body: JSON.stringify({ graceHours: 24 }) });
        toast('Webhook secret rotated (24h dual-secret grace)');
        loadAll();
      } else if (btn.dataset.whTest) {
        const r = await api(`/api/webhooks/${btn.dataset.whTest}/test`, { method: 'POST', body: JSON.stringify({}) });
        toast(`Webhook ping: ${r.delivery && r.delivery.ok ? 'DELIVERED' : r.delivery && r.delivery.error}`);
      } else if (btn.dataset.whDel) {
        await api(`/api/webhooks/${btn.dataset.whDel}`, { method: 'DELETE' });
        toast('Webhook deleted');
        loadAll();
      } else if (btn.dataset.keyDel) {
        await api(`/api/api-keys/${btn.dataset.keyDel}`, { method: 'DELETE' });
        toast('API key revoked');
        loadAll();
      }
    } catch (err) {
      toast(`Error: ${err.message}`);
    }
  });

  connectSse();
  loadAll();
})();
