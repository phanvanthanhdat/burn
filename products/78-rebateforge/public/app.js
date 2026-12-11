'use strict';

(function () {
  const state = {
    apiKey: 'rf_admin_demo_key_2026',
    period: '2026-Q4',
    partners: [],
    auditFreezeActive: false,
    sse: null,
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
    const sign = n < 0 ? '-' : '';
    return `${sign}${currency || 'USD'} ${Math.abs(n).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
  }

  function showToast(msg, isError) {
    const banner = $('toastBanner');
    banner.textContent = msg;
    banner.className = isError ? 'toast error' : 'toast';
    setTimeout(() => {
      banner.className = 'toast hidden';
    }, 4500);
  }

  async function api(path, options) {
    const opts = options || {};
    const headers = Object.assign({ 'X-API-Key': state.apiKey }, opts.headers || {});
    if (opts.body && !headers['Content-Type']) {
      headers['Content-Type'] = 'application/json';
    }
    const res = await fetch(path, {
      method: opts.method || 'GET',
      headers,
      body: opts.body ? JSON.stringify(opts.body) : undefined,
    });
    const text = await res.text();
    let data = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch {
      data = { raw: text };
    }
    if (!res.ok) {
      throw new Error(`${data.error || res.status}: ${data.message || 'Request failed'}`);
    }
    return data;
  }

  function populatePartnerSelects(partners) {
    const ids = ['agrPartner', 'txPartner', 'stlPartner', 'invPartner'];
    for (const id of ids) {
      const sel = $(id);
      if (!sel) continue;
      const prev = sel.value;
      sel.replaceChildren();
      for (const p of partners) {
        const opt = document.createElement('option');
        opt.value = p.id;
        opt.textContent = `${p.name} (${p.code})`;
        sel.appendChild(opt);
      }
      if (prev && partners.some((p) => p.id === prev)) sel.value = prev;
    }
  }

  function statusPill(text, tone) {
    return el('span', `status-pill status-${tone}`, text);
  }

  async function loadOverview() {
    const data = await api(`/api/overview?period=${encodeURIComponent(state.period)}`);
    const s = data.summary;
    state.auditFreezeActive = Boolean(s.auditFreezeActive);

    const kpis = $('overviewKpis');
    kpis.replaceChildren(
      buildKpi('Active Partners', String(s.partnerCount)),
      buildKpi('Eligible Channel Volume', fmtMoney(s.totalVolumeCents, 'USD')),
      buildKpi('Combined ASC 606 Accrual', fmtMoney(s.totalAccruedCents, 'USD')),
      buildKpi('Cleared / Blocked Gates', `${s.clearedPartners} / ${s.blockedPartners}`),
      buildKpi('Open Disputes', String(s.openDisputesCount))
    );

    const tbody = $('overviewPartnersBody');
    tbody.replaceChildren();
    for (const ps of s.partnerSummaries) {
      const tr = el('tr');
      tr.appendChild(el('td', '', ps.partnerName));
      tr.appendChild(el('td', '', `${ps.region} / ${ps.tier}`));
      tr.appendChild(el('td', '', fmtMoney(ps.eligibleVolumeCents, ps.currency)));
      tr.appendChild(el('td', '', fmtMoney(ps.totalCombinedAccrualCents, ps.currency)));
      tr.appendChild(el('td', '', fmtMoney(ps.trueUpDeltaCents, ps.currency)));
      const lockTd = el('td');
      lockTd.appendChild(statusPill(ps.locked ? 'LOCKED' : 'OPEN', ps.locked ? 'ok' : 'warn'));
      tr.appendChild(lockTd);
      const gateTd = el('td');
      gateTd.appendChild(statusPill(ps.gateDecision, ps.gateDecision === 'CLEARED' ? 'ok' : 'bad'));
      tr.appendChild(gateTd);
      tbody.appendChild(tr);
    }

    const alerts = $('cliffAlertsList');
    alerts.replaceChildren();
    if (!s.cliffAlerts || s.cliffAlerts.length === 0) {
      alerts.appendChild(el('p', 'muted', 'No partners currently within 25% of a retroactive tier cliff.'));
    } else {
      for (const a of s.cliffAlerts) {
        alerts.appendChild(
          el(
            'div',
            'alert-item',
            `${a.partnerName}: ${fmtMoney(a.amountToNextTierCents, 'USD')} away from ${a.nextTierLabel} (+${fmtMoney(a.cliffJumpPreviewCents, 'USD')} retroactive jump)`
          )
        );
      }
    }

    $('freezeStatusBox').textContent = state.auditFreezeActive
      ? `Audit Freeze: ACTIVE (${data.auditFreeze.reason || 'Audit hold'})`
      : 'Audit Freeze: INACTIVE';
  }

  function buildKpi(label, value) {
    const card = el('div', 'kpi-card');
    card.appendChild(el('div', 'kpi-label', label));
    card.appendChild(el('div', 'kpi-value', value));
    return card;
  }

  async function loadAgreements() {
    const data = await api('/api/agreements');
    const tbody = $('agreementsBody');
    tbody.replaceChildren();
    for (const a of data.agreements) {
      const tr = el('tr');
      tr.appendChild(el('td', '', `${a.id} — ${a.name}`));
      tr.appendChild(el('td', '', a.partnerId));
      tr.appendChild(el('td', '', a.rebateType));
      tr.appendChild(el('td', '', a.period));
      const stTd = el('td');
      stTd.appendChild(statusPill(a.status, a.status === 'ACTIVE' ? 'ok' : 'warn'));
      tr.appendChild(stTd);
      const actTd = el('td');
      if (a.status !== 'ACTIVE') {
        const signBtn = el('button', 'btn btn-primary btn-sm', 'Sign (RFAG1)');
        signBtn.type = 'button';
        signBtn.addEventListener('click', async () => {
          try {
            await api(`/api/agreements/${encodeURIComponent(a.id)}/sign`, { method: 'POST', body: { notes: 'Signed via Studio' } });
            showToast(`Agreement ${a.id} signed with RFAG1 certificate`);
            await refreshAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        actTd.appendChild(signBtn);
      } else {
        actTd.appendChild(el('span', 'muted', a.certificate ? a.certificate.kid : 'Active'));
      }
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    }
  }

  async function loadAccruals() {
    const data = await api(`/api/accruals?period=${encodeURIComponent(state.period)}`);
    const tbody = $('accrualsBody');
    tbody.replaceChildren();
    for (const acc of data.accruals || []) {
      const tr = el('tr');
      tr.appendChild(el('td', '', acc.partnerName));
      tr.appendChild(el('td', '', fmtMoney(acc.totalCombinedAccrualCents, acc.currency)));
      tr.appendChild(el('td', '', fmtMoney(acc.priorAccruedCents, acc.currency)));
      tr.appendChild(el('td', '', fmtMoney(acc.trueUpDeltaCents, acc.currency)));
      const stTd = el('td');
      stTd.appendChild(statusPill(acc.locked ? 'LOCKED' : 'OPEN', acc.locked ? 'ok' : 'warn'));
      tr.appendChild(stTd);
      const actTd = el('td', 'inline-controls');
      if (!acc.locked) {
        const postBtn = el('button', 'btn btn-secondary btn-sm', 'Post JE');
        postBtn.type = 'button';
        postBtn.addEventListener('click', async () => {
          try {
            await api('/api/accruals/post-je', { method: 'POST', body: { partnerId: acc.partnerId, period: state.period } });
            showToast(`Posted balanced ASC 606 JE for ${acc.partnerName}`);
            await refreshAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        const lockBtn = el('button', 'btn btn-primary btn-sm', 'Lock (RFAC1)');
        lockBtn.type = 'button';
        lockBtn.addEventListener('click', async () => {
          try {
            await api('/api/accruals/lock', { method: 'POST', body: { partnerId: acc.partnerId, period: state.period } });
            showToast(`Locked period ${state.period} for ${acc.partnerName}`);
            await refreshAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        actTd.appendChild(postBtn);
        actTd.appendChild(lockBtn);
      }
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    }

    const jBody = $('journalsBody');
    jBody.replaceChildren();
    for (const je of data.journals || []) {
      const tr = el('tr');
      tr.appendChild(el('td', '', je.id));
      tr.appendChild(el('td', '', je.partnerId));
      tr.appendChild(el('td', '', je.entryType));
      tr.appendChild(el('td', '', fmtMoney(je.totalDebitsCents, je.currency)));
      tr.appendChild(el('td', '', fmtMoney(je.totalCreditsCents, je.currency)));
      const bTd = el('td');
      bTd.appendChild(statusPill(je.balanced ? 'BALANCED' : 'IMBALANCED', je.balanced ? 'ok' : 'bad'));
      tr.appendChild(bTd);
      tr.appendChild(el('td', '', je.memo));
      jBody.appendChild(tr);
    }
  }

  async function loadMdfAndSpa() {
    const [mdfData, spaData] = await Promise.all([api('/api/mdf/claims'), api('/api/spa/claims')]);
    const mBody = $('mdfClaimsBody');
    mBody.replaceChildren();
    for (const c of mdfData.claims || []) {
      const tr = el('tr');
      tr.appendChild(el('td', '', c.id));
      tr.appendChild(el('td', '', c.partnerId));
      tr.appendChild(el('td', '', `${c.activityName} (${c.vendorInvoiceNumber})`));
      tr.appendChild(el('td', '', fmtMoney(c.reimbursableCents, c.currency)));
      const stTd = el('td');
      stTd.appendChild(statusPill(c.status, c.status === 'APPROVED' ? 'ok' : c.status === 'REJECTED' ? 'bad' : 'warn'));
      tr.appendChild(stTd);
      const actTd = el('td');
      if (c.status === 'PENDING_APPROVAL') {
        const appBtn = el('button', 'btn btn-primary btn-sm', 'Approve');
        appBtn.type = 'button';
        appBtn.addEventListener('click', async () => {
          try {
            await api(`/api/mdf/claims/${encodeURIComponent(c.id)}/review`, {
              method: 'POST',
              body: { decision: 'APPROVED', notes: 'Approved via Studio' },
            });
            showToast(`MDF claim ${c.id} approved`);
            await refreshAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        actTd.appendChild(appBtn);
      } else {
        actTd.appendChild(el('span', 'muted', c.reviewedBy || '-'));
      }
      tr.appendChild(actTd);
      mBody.appendChild(tr);
    }

    const sBody = $('spaClaimsBody');
    sBody.replaceChildren();
    for (const c of spaData.claims || []) {
      const tr = el('tr');
      tr.appendChild(el('td', '', c.id));
      tr.appendChild(el('td', '', c.partnerId));
      tr.appendChild(el('td', '', `${c.sku} / ${c.endCustomer}`));
      tr.appendChild(el('td', '', String(c.units)));
      tr.appendChild(el('td', '', fmtMoney(c.billbackCents, c.currency)));
      const stTd = el('td');
      stTd.appendChild(statusPill(c.status, 'ok'));
      tr.appendChild(stTd);
      sBody.appendChild(tr);
    }
  }

  async function loadSettlementsAndDisputes() {
    const [stlData, dspData] = await Promise.all([api('/api/settlements'), api('/api/disputes')]);
    const sBody = $('settlementsBody');
    sBody.replaceChildren();
    for (const s of stlData.settlements || []) {
      const tr = el('tr');
      tr.appendChild(el('td', '', s.id));
      tr.appendChild(el('td', '', s.partnerName));
      tr.appendChild(el('td', '', s.period));
      tr.appendChild(el('td', '', fmtMoney(s.volumeRebateCents, s.currency)));
      tr.appendChild(el('td', '', fmtMoney(s.mdfReimbursementCents + s.spaBillbackCents, s.currency)));
      tr.appendChild(el('td', '', fmtMoney(s.netPayableCents, s.currency)));
      const stTd = el('td');
      stTd.appendChild(statusPill(s.status, s.status === 'CERTIFIED' ? 'ok' : 'warn'));
      tr.appendChild(stTd);
      const actTd = el('td');
      if (s.status !== 'CERTIFIED') {
        const certBtn = el('button', 'btn btn-primary btn-sm', 'Certify (RFST1)');
        certBtn.type = 'button';
        certBtn.addEventListener('click', async () => {
          try {
            await api(`/api/settlements/${encodeURIComponent(s.id)}/certify`, { method: 'POST', body: { notes: 'Certified via Studio' } });
            showToast(`Settlement ${s.id} certified with RFST1`);
            await refreshAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        actTd.appendChild(certBtn);
      } else {
        actTd.appendChild(el('span', 'muted', s.certificate ? s.certificate.kid : 'Certified'));
      }
      tr.appendChild(actTd);
      sBody.appendChild(tr);
    }

    const dBody = $('disputesBody');
    dBody.replaceChildren();
    for (const d of dspData.disputes || []) {
      const tr = el('tr');
      tr.appendChild(el('td', '', d.id));
      tr.appendChild(el('td', '', d.partnerId));
      tr.appendChild(el('td', '', d.period));
      tr.appendChild(el('td', '', d.category));
      tr.appendChild(el('td', '', d.reason));
      const stTd = el('td');
      stTd.appendChild(statusPill(d.status, d.status === 'RESOLVED' ? 'ok' : 'bad'));
      tr.appendChild(stTd);
      const actTd = el('td');
      if (d.status === 'OPEN') {
        const resBtn = el('button', 'btn btn-primary btn-sm', 'Resolve');
        resBtn.type = 'button';
        resBtn.addEventListener('click', async () => {
          try {
            await api(`/api/disputes/${encodeURIComponent(d.id)}/resolve`, { method: 'POST', body: { notes: 'Reconciled in Studio' } });
            showToast(`Dispute ${d.id} resolved`);
            await refreshAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        actTd.appendChild(resBtn);
      } else {
        actTd.appendChild(el('span', 'muted', d.resolvedBy || '-'));
      }
      tr.appendChild(actTd);
      dBody.appendChild(tr);
    }
  }

  async function loadVaultAndPortal() {
    const [vData, iData] = await Promise.all([api('/api/vault/artifacts'), api('/api/portal/invites')]);
    const vBody = $('vaultBody');
    vBody.replaceChildren();
    for (const a of vData.artifacts || []) {
      const tr = el('tr');
      tr.appendChild(el('td', '', a.id));
      tr.appendChild(el('td', '', a.partnerId));
      tr.appendChild(el('td', '', `${a.category} — ${a.filename}`));
      tr.appendChild(el('td', '', a.legalHold ? '7-YR HOLD' : 'NONE'));
      const stTd = el('td');
      stTd.appendChild(statusPill(a.shredded ? 'SHREDDED' : 'ENCRYPTED', a.shredded ? 'bad' : 'ok'));
      tr.appendChild(stTd);
      vBody.appendChild(tr);
    }

    const iBody = $('invitesBody');
    iBody.replaceChildren();
    for (const inv of iData.invites || []) {
      const tr = el('tr');
      tr.appendChild(el('td', '', inv.inviteCode));
      tr.appendChild(el('td', '', inv.partnerName));
      tr.appendChild(el('td', '', inv.contactEmail));
      tr.appendChild(el('td', '', (inv.createdAt || '').slice(0, 10)));
      iBody.appendChild(tr);
    }
  }

  async function loadGovernanceAndAudit() {
    const [aData, wData] = await Promise.all([api('/api/audit'), api('/api/webhooks')]);
    const badge = $('auditChainBadge');
    badge.textContent = aData.chain.valid ? `VERIFIED (${aData.chain.count})` : 'TAMPER DETECTED';
    badge.className = aData.chain.valid ? 'status-pill status-ok' : 'status-pill status-bad';

    const aBody = $('auditBody');
    aBody.replaceChildren();
    for (const entry of (aData.entries || []).slice(0, 25)) {
      const tr = el('tr');
      tr.appendChild(el('td', '', String(entry.seq)));
      tr.appendChild(el('td', '', entry.action));
      tr.appendChild(el('td', '', entry.actor));
      tr.appendChild(el('td', '', entry.targetId || '-'));
      tr.appendChild(el('td', '', (entry.hash || '').slice(0, 12)));
      aBody.appendChild(tr);
    }

    const wBody = $('webhooksBody');
    wBody.replaceChildren();
    for (const wh of wData.webhooks || []) {
      const tr = el('tr');
      tr.appendChild(el('td', '', wh.id));
      tr.appendChild(el('td', '', wh.url));
      tr.appendChild(el('td', '', (wh.events || []).join(', ')));
      tr.appendChild(el('td', '', wh.active ? 'YES' : 'NO'));
      wBody.appendChild(tr);
    }
  }

  async function refreshAll() {
    try {
      const pData = await api('/api/partners');
      state.partners = pData.partners || [];
      populatePartnerSelects(state.partners);
      await Promise.all([
        loadOverview(),
        loadAgreements(),
        loadAccruals(),
        loadMdfAndSpa(),
        loadSettlementsAndDisputes(),
        loadVaultAndPortal(),
        loadGovernanceAndAudit(),
      ]);
    } catch (err) {
      showToast(err.message, true);
    }
  }

  function connectSse() {
    if (state.sse) state.sse.close();
    const badge = $('sseBadge');
    const es = new EventSource(`/api/events?apiKey=${encodeURIComponent(state.apiKey)}`);
    state.sse = es;
    es.addEventListener('connected', () => {
      badge.textContent = 'SSE: Live';
      badge.className = 'status-pill status-ok';
    });
    es.onerror = () => {
      badge.textContent = 'SSE: Reconnecting';
      badge.className = 'status-pill status-warn';
    };
  }

  function wireEvents() {
    const viewTitles = {
      overview: 'Overview & Retroactive Cliff Radar',
      agreements: 'Rebate Agreements & BigInt Tier Simulator',
      accruals: 'Transactions & ASC 606 Accrual Journals',
      mdf: 'Channel MDF Co-Op & Ship-and-Debit SPA Billbacks',
      settlements: 'Settlement Statements, Disputes & Payout Gate',
      vault: '7-Year Encrypted Contract Vault & Partner Portal',
      governance: 'Governance, Audit Freeze & SHA-256 Chain',
    };

    document.querySelectorAll('.nav-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        const target = btn.getAttribute('data-view');
        document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));
        document.querySelectorAll('.view-panel').forEach((p) => p.classList.remove('active'));
        btn.classList.add('active');
        const panel = $(`view-${target}`);
        if (panel) panel.classList.add('active');
        $('viewTitle').textContent = viewTitles[target] || 'RebateForge';
      });
    });

    $('apiKeySelect').addEventListener('change', (e) => {
      state.apiKey = e.target.value;
      connectSse();
      refreshAll();
    });

    $('periodSelect').addEventListener('change', (e) => {
      state.period = e.target.value;
      refreshAll();
    });

    $('refreshBtn').addEventListener('click', refreshAll);

    $('exportAgreementsBtn').addEventListener('click', () => {
      window.open(`/api/exports/agreements.csv?apiKey=${encodeURIComponent(state.apiKey)}`, '_blank');
    });
    $('exportAccrualsBtn').addEventListener('click', () => {
      window.open(`/api/exports/accruals.csv?period=${encodeURIComponent(state.period)}&apiKey=${encodeURIComponent(state.apiKey)}`, '_blank');
    });
    $('exportDossierBtn').addEventListener('click', () => {
      window.open(`/api/exports/dossier.html?period=${encodeURIComponent(state.period)}&apiKey=${encodeURIComponent(state.apiKey)}`, '_blank');
    });

    $('runRadarBtn').addEventListener('click', async () => {
      try {
        const res = await api('/api/governance/radar-sweep', { method: 'POST', body: { period: state.period } });
        showToast(`Radar sweep ${res.sweep.id} certified (${res.sweep.findingCount} findings)`);
        await refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $('simForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const volumeCents = Math.round(Number($('simVolume').value || 0) * 100);
        const res = await api('/api/agreements/simulate', {
          method: 'POST',
          body: {
            rebateType: $('simType').value,
            volumeCents,
            tiers: [
              { label: 'Tier 1', minCents: 0, maxCents: 10000000, rateBps: 200 },
              { label: 'Tier 2', minCents: 10000000, maxCents: 25000000, rateBps: 400 },
              { label: 'Tier 3', minCents: 25000000, maxCents: null, rateBps: 600 },
            ],
          },
        });
        $('simOutput').textContent = JSON.stringify(res.simulation, null, 2);
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $('agreementForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const type = $('agrType').value;
        const topBps = Number($('agrRateBps').value || 500);
        const body = {
          partnerId: $('agrPartner').value,
          name: $('agrName').value,
          period: state.period,
          rebateType: type,
          effectiveFrom: '2026-10-01',
          effectiveTo: '2026-12-31',
        };
        if (type === 'PER_UNIT_FIXED') {
          body.perUnitCents = 1500;
        } else {
          body.tiers = [
            { label: 'Base', minCents: 0, maxCents: 10000000, rateBps: Math.max(100, Math.floor(topBps / 2)) },
            { label: 'Top', minCents: 10000000, maxCents: null, rateBps: topBps },
          ];
        }
        await api('/api/agreements', { method: 'POST', body });
        showToast('Draft rebate agreement created and linted');
        $('agrName').value = '';
        await refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $('txForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await api('/api/transactions', {
          method: 'POST',
          body: {
            partnerId: $('txPartner').value,
            period: state.period,
            invoiceNumber: $('txInvoice').value,
            sku: $('txSku').value,
            txType: $('txType').value,
            amountCents: Math.round(Number($('txAmountDollars').value || 0) * 100),
            units: 10,
          },
        });
        showToast('Transaction ingested cleanly');
        $('txInvoice').value = '';
        await refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $('genSettlementBtn').addEventListener('click', async () => {
      try {
        const res = await api('/api/settlements', {
          method: 'POST',
          body: { partnerId: $('stlPartner').value, period: state.period },
        });
        showToast(`Generated settlement ${res.settlement.id}`);
        await refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $('checkGateBtn').addEventListener('click', async () => {
      const pid = $('stlPartner').value;
      try {
        const res = await fetch(
          `/api/gate/payout?partnerId=${encodeURIComponent(pid)}&period=${encodeURIComponent(state.period)}`,
          { headers: { 'X-API-Key': state.apiKey } }
        );
        const data = await res.json();
        $('gateOutput').textContent = JSON.stringify({ httpStatus: res.status, ...data }, null, 2);
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $('rotateKekBtn').addEventListener('click', async () => {
      try {
        const res = await api('/api/vault/rotate-kek', { method: 'POST' });
        showToast(`Vault KEK rotated to ${res.activeKekId} (${res.rewrappedDeks} DEKs re-wrapped)`);
        await refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $('inviteForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const res = await api('/api/portal/invites', {
          method: 'POST',
          body: { partnerId: $('invPartner').value, contactEmail: $('invEmail').value },
        });
        $('invitePinBox').textContent = `Invite Code: ${res.invite.inviteCode} | One-Time PIN: ${res.oneTimePin}`;
        showToast('Partner portal invite issued');
        await refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $('toggleFreezeBtn').addEventListener('click', async () => {
      try {
        await api('/api/governance/freeze', {
          method: 'POST',
          body: { active: !state.auditFreezeActive, reason: 'Studio controller freeze toggle' },
        });
        showToast(`Audit freeze ${!state.auditFreezeActive ? 'ENABLED' : 'LIFTED'}`);
        await refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $('rotateEdKeyBtn').addEventListener('click', async () => {
      try {
        const res = await api('/api/security/rotate-signing-key', { method: 'POST' });
        showToast(`Ed25519 JWKS rotated to ${res.activeKid}`);
        await refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });
  }

  document.addEventListener('DOMContentLoaded', () => {
    wireEvents();
    connectSse();
    refreshAll();
  });
})();
