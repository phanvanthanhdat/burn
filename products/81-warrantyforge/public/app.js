'use strict';

(function () {
  const roleSelect = document.getElementById('roleSelect');
  const periodSelect = document.getElementById('periodSelect');
  const toastEl = document.getElementById('toast');
  const sseFeed = document.getElementById('sseFeed');
  let eventSource = null;
  let toastTimer = null;

  function showToast(msg) {
    toastEl.textContent = msg;
    toastEl.classList.add('visible');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toastEl.classList.remove('visible'), 3600);
  }

  function clearEl(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function createEl(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function createPill(text, tone) {
    return createEl('span', `pill pill-${tone || 'info'}`, text);
  }

  function fmtCents(cents) {
    const n = Number(cents || 0);
    const sign = n < 0 ? '-' : '';
    return `${sign}$${(Math.abs(n) / 100).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
  }

  async function api(path, options = {}) {
    const headers = Object.assign(
      { 'X-API-Key': roleSelect.value },
      options.body ? { 'Content-Type': 'application/json' } : {},
      options.headers || {}
    );
    const res = await fetch(path, {
      method: options.method || 'GET',
      headers,
      body: options.body ? JSON.stringify(options.body) : undefined,
    });
    const text = await res.text();
    let json = null;
    try {
      json = JSON.parse(text);
    } catch {
      json = { raw: text };
    }
    if (!res.ok) {
      throw new Error(json.error || `HTTP ${res.status}`);
    }
    return json;
  }

  function buildTable(tableEl, headers, rows) {
    clearEl(tableEl);
    const thead = document.createElement('thead');
    const trH = document.createElement('tr');
    for (const h of headers) {
      trH.appendChild(createEl('th', h.num ? 'num' : '', h.label));
    }
    thead.appendChild(trH);
    tableEl.appendChild(thead);

    const tbody = document.createElement('tbody');
    if (rows.length === 0) {
      const tr = document.createElement('tr');
      const td = createEl('td', '', 'No records found');
      td.colSpan = headers.length;
      tr.appendChild(td);
      tbody.appendChild(tr);
    } else {
      for (const cells of rows) {
        const tr = document.createElement('tr');
        cells.forEach((cell, idx) => {
          const td = createEl('td', headers[idx]?.num ? 'num' : '');
          if (cell instanceof Node) {
            td.appendChild(cell);
          } else {
            td.textContent = cell === null || cell === undefined ? '' : String(cell);
          }
          tr.appendChild(td);
        });
        tbody.appendChild(tr);
      }
    }
    tableEl.appendChild(tbody);
  }

  function appendSseItem(label) {
    const item = createEl('div', 'sse-item', `${new Date().toLocaleTimeString()} — ${label}`);
    sseFeed.prepend(item);
    while (sseFeed.children.length > 12) {
      sseFeed.removeChild(sseFeed.lastChild);
    }
  }

  function connectSse() {
    if (eventSource) eventSource.close();
    eventSource = new EventSource(`/api/events?apiKey=${encodeURIComponent(roleSelect.value)}`);
    const events = [
      'connected',
      'claim.submitted',
      'claim.inspected',
      'claim.certified',
      'reserve.prepared',
      'reserve.certified',
      'recovery.certified',
      'radar.completed',
      'governance.freeze_updated',
    ];
    for (const evt of events) {
      eventSource.addEventListener(evt, (e) => {
        appendSseItem(`${evt}: ${e.data}`);
      });
    }
  }

  async function loadOverview() {
    const period = periodSelect.value;
    const data = await api(`/api/overview?period=${encodeURIComponent(period)}`);
    document.getElementById('auditPackLink').href = `/api/exports/audit-pack.html?period=${encodeURIComponent(period)}`;

    const banner = document.getElementById('gateBanner');
    clearEl(banner);
    banner.className = `banner ${data.gate.passed ? 'banner-pass' : 'banner-blocked'}`;
    const left = createEl('div');
    left.appendChild(createEl('strong', '', `Warranty & ASC 460 Close Gate (${period}): ${data.gate.status} `));
    left.appendChild(createEl('span', '', `| Actor: ${data.actor.name} (${data.actor.role}, Scope: ${data.actor.regionScope})`));
    banner.appendChild(left);
    banner.appendChild(
      createPill(data.globalFreeze.active ? 'FREEZE ACTIVE' : (data.auditChain.valid ? 'AUDIT CHAIN VERIFIED' : 'AUDIT BROKEN'), data.globalFreeze.active ? 'danger' : 'ok')
    );

    const kpis = document.getElementById('overviewKpis');
    clearEl(kpis);
    const cards = [
      { label: 'Ending ASC 460 Reserve', val: fmtCents(data.reserveSummary.endingReserveCents), sub: data.reserveSummary.locked ? 'Certified & Locked (WFRS1)' : 'Draft / Open Period' },
      { label: 'Vendor Recovery Receivable', val: fmtCents(data.reserveSummary.vendorRecoveryReceivableCents), sub: `Net Exposure: ${fmtCents(data.reserveSummary.netEconomicExposureCents)}` },
      { label: 'ASC 606 Extended Deferred', val: fmtCents(data.reserveSummary.asc606DeferredSoldCents), sub: 'Isolated from ASC 460' },
      { label: 'Serialized Assets / Epidemic Lots', val: `${data.counts.serials} / ${data.counts.epidemicLots}`, sub: 'Real-time lot failure monitor' },
      { label: 'RMA Claims (Certified / Fraud Hold)', val: `${data.counts.claims} (${data.rmaMetrics.certifiedCount} / ${data.rmaMetrics.fraudHoldCount})`, sub: `NTF Rate: ${(data.rmaMetrics.ntfRateBps / 100).toFixed(2)}%` },
    ];
    for (const c of cards) {
      const card = createEl('div', 'kpi-card');
      card.appendChild(createEl('div', 'kpi-label', c.label));
      card.appendChild(createEl('div', 'kpi-value', c.val));
      card.appendChild(createEl('div', 'kpi-sub', c.sub));
      kpis.appendChild(card);
    }

    const findingsEl = document.getElementById('gateFindings');
    clearEl(findingsEl);
    if (data.gate.blockers.length === 0 && data.gate.warnings.length === 0) {
      findingsEl.appendChild(createPill('ALL CONTROLS GREEN', 'ok'));
    } else {
      for (const b of data.gate.blockers) {
        const row = createEl('div', 'sse-item');
        row.appendChild(createPill('BLOCKER', 'danger'));
        row.appendChild(document.createTextNode(` ${b.code}: ${b.detail}`));
        findingsEl.appendChild(row);
      }
      for (const w of data.gate.warnings) {
        const row = createEl('div', 'sse-item');
        row.appendChild(createPill('WARNING', 'warn'));
        row.appendChild(document.createTextNode(` ${w.code}: ${w.detail}`));
        findingsEl.appendChild(row);
      }
    }
  }

  async function loadPolicies() {
    const data = await api('/api/policies');
    buildTable(
      document.getElementById('policiesTable'),
      [
        { label: 'ID' },
        { label: 'Name' },
        { label: 'Standard' },
        { label: 'Term', num: true },
        { label: 'Fail Rate', num: true },
        { label: 'Recovery', num: true },
        { label: 'Status' },
        { label: 'Action' },
      ],
      data.policies.map((p) => {
        const actionCell = createEl('div', 'btn-row');
        if (p.status === 'DRAFT') {
          const btn = createEl('button', 'btn btn-secondary', 'Publish');
          btn.type = 'button';
          btn.addEventListener('click', async () => {
            try {
              await api(`/api/policies/${encodeURIComponent(p.id)}/publish`, { method: 'POST', body: {} });
              showToast(`Published ${p.id}`);
              loadPolicies();
            } catch (err) {
              showToast(err.message);
            }
          });
          actionCell.appendChild(btn);
        } else {
          actionCell.appendChild(createPill('ACTIVE', 'ok'));
        }
        return [
          p.id,
          p.name,
          p.accountingType,
          `${p.durationMonths}m`,
          `${(p.expectedFailureRateBps / 100).toFixed(2)}%`,
          `${(p.supplierRecoveryBps / 100).toFixed(1)}%`,
          createPill(p.status, p.status === 'ACTIVE' ? 'ok' : 'warn'),
          actionCell,
        ];
      })
    );
  }

  async function loadSerials() {
    const data = await api('/api/serials');
    buildTable(
      document.getElementById('lotsTable'),
      [
        { label: 'Lot Code' },
        { label: 'SKU' },
        { label: 'Supplier' },
        { label: 'Shipped', num: true },
        { label: 'Failed', num: true },
        { label: 'NTF', num: true },
        { label: 'Failure Rate', num: true },
        { label: 'Severity' },
      ],
      data.lots.map((l) => [
        l.lotCode,
        l.sku,
        l.supplierName,
        l.shippedUnits,
        l.failedUnits,
        l.ntfCount,
        `${(l.failureRateBps / 100).toFixed(2)}%`,
        createPill(l.severity, l.epidemicAlert ? 'danger' : (l.severity === 'WATCH' ? 'warn' : 'ok')),
      ])
    );

    buildTable(
      document.getElementById('serialsTable'),
      [
        { label: 'Serial #' },
        { label: 'SKU' },
        { label: 'Lot' },
        { label: 'Customer' },
        { label: 'Region' },
        { label: 'Policy' },
        { label: 'Expires' },
        { label: 'Status' },
      ],
      data.serials.map((s) => [
        s.serialNumber,
        s.sku,
        s.lotCode,
        s.customerId,
        `${s.region} (${s.country})`,
        s.extendedPolicyId ? `${s.policyId} + EXT` : s.policyId,
        String(s.warrantyExpiryAt || '').slice(0, 10),
        createPill(s.status, s.status === 'ACTIVE' ? 'ok' : 'danger'),
      ])
    );
  }

  async function loadClaims() {
    const data = await api('/api/claims');
    buildTable(
      document.getElementById('claimsTable'),
      [
        { label: 'RMA #' },
        { label: 'Serial' },
        { label: 'Period' },
        { label: 'Failure' },
        { label: 'Fraud' },
        { label: 'Disposition' },
        { label: 'Net Payout', num: true },
        { label: 'Status' },
        { label: 'Actions' },
      ],
      data.claims.map((c) => {
        const actions = createEl('div', 'btn-row');
        if (c.status === 'SUBMITTED' || c.status === 'IN_TRIAGE') {
          const inspBtn = createEl('button', 'btn btn-secondary', 'Inspect');
          inspBtn.type = 'button';
          inspBtn.addEventListener('click', async () => {
            try {
              await api(`/api/claims/${encodeURIComponent(c.id)}/inspect`, {
                method: 'POST',
                body: {
                  rootCause: 'SUPPLIER_COMPONENT_DEFECT',
                  defectiveComponentSku: 'COMP-STD-01',
                  partsCostCents: 22000,
                  laborCostCents: 8000,
                  shippingCostCents: 4000,
                  disposition: 'REPAIR',
                },
              });
              showToast(`Inspected ${c.rmaNumber}`);
              refreshAll();
            } catch (err) {
              showToast(err.message);
            }
          });
          actions.appendChild(inspBtn);
        }
        if (c.status === 'FRAUD_HOLD') {
          const clrBtn = createEl('button', 'btn btn-secondary', 'Clear Fraud');
          clrBtn.type = 'button';
          clrBtn.addEventListener('click', async () => {
            try {
              await api(`/api/claims/${encodeURIComponent(c.id)}/clear-fraud`, { method: 'POST', body: { notes: 'Manual provenance check passed' } });
              showToast(`Cleared fraud hold on ${c.rmaNumber}`);
              refreshAll();
            } catch (err) {
              showToast(err.message);
            }
          });
          actions.appendChild(clrBtn);
        }
        if (c.status === 'INSPECTED') {
          const certBtn = createEl('button', 'btn', 'Certify WFCL1');
          certBtn.type = 'button';
          certBtn.addEventListener('click', async () => {
            try {
              await api(`/api/claims/${encodeURIComponent(c.id)}/certify`, { method: 'POST', body: { notes: 'Certified via Studio' } });
              showToast(`Certified ${c.rmaNumber} (WFCL1)`);
              refreshAll();
            } catch (err) {
              showToast(err.message);
            }
          });
          actions.appendChild(certBtn);
        }
        const tone = c.status === 'CERTIFIED' ? 'ok' : (c.status === 'FRAUD_HOLD' || c.status === 'DENIED' ? 'danger' : 'warn');
        const fraudTone = (c.fraud?.score || 0) >= 60 ? 'danger' : ((c.fraud?.score || 0) >= 30 ? 'warn' : 'ok');
        return [
          c.rmaNumber,
          c.serialNumber,
          c.periodKey,
          c.failureCode,
          createPill(`${c.fraud?.score ?? 0} (${c.fraud?.riskTier || 'LOW'})`, fraudTone),
          c.disposition || '-',
          fmtCents(c.netPayoutCents),
          createPill(c.status, tone),
          actions,
        ];
      })
    );
  }

  async function loadReserves() {
    const period = periodSelect.value;
    const data = await api(`/api/reserves?period=${encodeURIComponent(period)}`);
    const rf = data.rollForward;

    const cardsEl = document.getElementById('reserveSummaryCards');
    clearEl(cardsEl);
    const items = [
      { label: 'Opening Reserve', val: fmtCents(rf.openingReserveCents) },
      { label: 'Current Provision (ASC 460)', val: fmtCents(rf.currentPeriodProvisionCents) },
      { label: 'Certified Settlements', val: fmtCents(-rf.settlementsCents) },
      { label: 'Epidemic / Estimate Adj', val: fmtCents(rf.changeInEstimateCents) },
      { label: 'Ending Gross Reserve', val: fmtCents(rf.endingReserveCents) },
    ];
    for (const it of items) {
      const card = createEl('div', 'kpi-card');
      card.appendChild(createEl('div', 'kpi-label', it.label));
      card.appendChild(createEl('div', 'kpi-value', it.val));
      cardsEl.appendChild(card);
    }

    buildTable(
      document.getElementById('rollForwardTable'),
      [{ label: 'ASC 460-10-50-4 Line Item' }, { label: 'Amount', num: true }],
      [
        ['Opening Gross Warranty Liability', fmtCents(rf.openingReserveCents)],
        [`+ Current Period Provision (${rf.shippedAssuranceUnits} assurance units)`, fmtCents(rf.currentPeriodProvisionCents)],
        [`- Certified RMA Settlements (${rf.certifiedClaimCount} claims)`, fmtCents(-rf.settlementsCents)],
        ['+/- Change in Estimate & Epidemic Lot Surcharge', fmtCents(rf.changeInEstimateCents)],
        ['= Ending Gross Warranty Liability (ASC 460)', fmtCents(rf.endingReserveCents)],
        ['Supplier Recovery Receivable (Gross Presentation)', fmtCents(rf.vendorRecoveryReceivableCents)],
        ['Net Economic Warranty Exposure', fmtCents(rf.netEconomicExposureCents)],
        ['ASC 606 Extended Warranty Deferred Sold', fmtCents(rf.asc606Extended.deferredSoldCents)],
        ['ASC 606 Extended Quarterly Revenue Amortization', fmtCents(rf.asc606Extended.quarterlyAmortizationCents)],
      ]
    );

    buildTable(
      document.getElementById('jeTable'),
      [
        { label: 'JE Code' },
        { label: 'Description' },
        { label: 'Debit Account' },
        { label: 'Credit Account' },
        { label: 'Amount', num: true },
      ],
      rf.journalEntries.map((je) => [je.jeCode, je.description, je.debitAccount, je.creditAccount, fmtCents(je.amountCents)])
    );
  }

  async function loadRecoveryWaiversVault() {
    const [recData, waivData, vaultData] = await Promise.all([
      api('/api/recoveries'),
      api('/api/waivers'),
      api('/api/vault/documents'),
    ]);

    buildTable(
      document.getElementById('recoveriesTable'),
      [
        { label: 'Debit Memo' },
        { label: 'Supplier' },
        { label: 'Lot' },
        { label: 'Recovery', num: true },
        { label: 'Status' },
        { label: 'Action' },
      ],
      recData.recoveries.map((m) => {
        const cell = createEl('div', 'btn-row');
        if (m.status === 'DRAFT') {
          const btn = createEl('button', 'btn', 'Certify WFVR1');
          btn.type = 'button';
          btn.addEventListener('click', async () => {
            try {
              await api(`/api/recoveries/${encodeURIComponent(m.id)}/certify`, { method: 'POST', body: {} });
              showToast(`Certified ${m.debitMemoNumber}`);
              refreshAll();
            } catch (err) {
              showToast(err.message);
            }
          });
          cell.appendChild(btn);
        } else {
          cell.appendChild(createPill('WFVR1 SIGNED', 'ok'));
        }
        return [
          m.debitMemoNumber,
          m.supplierName,
          m.lotCode,
          fmtCents(m.totalRecoveryCents),
          createPill(m.status, m.status === 'ISSUED' ? 'ok' : 'warn'),
          cell,
        ];
      })
    );

    buildTable(
      document.getElementById('waiversTable'),
      [
        { label: 'ID' },
        { label: 'Type' },
        { label: 'Target' },
        { label: 'Status' },
        { label: 'Action' },
      ],
      waivData.waivers.map((w) => {
        const cell = createEl('div', 'btn-row');
        if (w.status === 'PENDING') {
          const btn = createEl('button', 'btn', 'Approve WFWA1');
          btn.type = 'button';
          btn.addEventListener('click', async () => {
            try {
              await api(`/api/waivers/${encodeURIComponent(w.id)}/approve`, { method: 'POST', body: {} });
              showToast(`Approved waiver ${w.id}`);
              refreshAll();
            } catch (err) {
              showToast(err.message);
            }
          });
          cell.appendChild(btn);
        } else if (w.status === 'APPROVED') {
          const revBtn = createEl('button', 'btn btn-danger', 'Revoke');
          revBtn.type = 'button';
          revBtn.addEventListener('click', async () => {
            try {
              await api(`/api/waivers/${encodeURIComponent(w.id)}/revoke`, { method: 'POST', body: { reason: 'Revoked in Studio' } });
              showToast(`Revoked waiver ${w.id}`);
              refreshAll();
            } catch (err) {
              showToast(err.message);
            }
          });
          cell.appendChild(revBtn);
        }
        return [
          w.id,
          w.waiverType,
          w.serialNumber || w.lotCode || w.claimId || '-',
          createPill(w.status, w.status === 'APPROVED' ? 'ok' : (w.status === 'REVOKED' ? 'danger' : 'warn')),
          cell,
        ];
      })
    );

    buildTable(
      document.getElementById('vaultTable'),
      [
        { label: 'Doc ID' },
        { label: 'Title' },
        { label: 'Customer' },
        { label: 'KEK' },
        { label: 'Legal Hold' },
        { label: 'Status' },
      ],
      vaultData.documents.map((d) => [
        d.id,
        d.title,
        d.customerId,
        d.kekIdAtWrite,
        createPill(d.legalHold ? '7Y LEGAL HOLD' : 'RELEASED', d.legalHold ? 'warn' : 'info'),
        createPill(d.shredded ? 'SHREDDED' : 'ENCRYPTED', d.shredded ? 'danger' : 'ok'),
      ])
    );
  }

  async function loadGovernance() {
    const [auditData] = await Promise.all([api('/api/audit')]);
    const banner = document.getElementById('auditChainBanner');
    clearEl(banner);
    banner.appendChild(
      createPill(
        auditData.chain.valid ? `SHA-256 CHAIN VERIFIED (${auditData.chain.count} records)` : 'CHAIN BROKEN',
        auditData.chain.valid ? 'ok' : 'danger'
      )
    );

    buildTable(
      document.getElementById('auditTable'),
      [{ label: 'Seq', num: true }, { label: 'Timestamp' }, { label: 'Action' }, { label: 'Actor' }, { label: 'Target' }],
      auditData.entries.slice(0, 25).map((e) => [e.seq, e.ts.slice(0, 19), e.action, e.actor, e.targetId || '-'])
    );

    try {
      const invData = await api('/api/portal/invites');
      buildTable(
        document.getElementById('invitesTable'),
        [{ label: 'Invite ID' }, { label: 'Customer' }, { label: 'Email' }, { label: 'Status' }],
        invData.invites.map((i) => [i.id, i.customerName, i.contactEmail, createPill(i.active ? 'ACTIVE' : 'DISABLED', 'ok')])
      );
    } catch {
      buildTable(document.getElementById('invitesTable'), [{ label: 'Status' }], [['Restricted to Admin / Director']]);
    }

    try {
      const whData = await api('/api/webhooks');
      buildTable(
        document.getElementById('webhooksTable'),
        [{ label: 'ID' }, { label: 'Name' }, { label: 'URL' }, { label: 'Status' }],
        whData.webhooks.map((w) => [w.id, w.name, w.url, createPill(w.active ? 'ACTIVE' : 'PAUSED', 'ok')])
      );
    } catch {
      buildTable(document.getElementById('webhooksTable'), [{ label: 'Status' }], [['Restricted role']]);
    }
  }

  async function refreshAll() {
    try {
      await loadOverview();
      await loadPolicies();
      await loadSerials();
      await loadClaims();
      await loadReserves();
      await loadRecoveryWaiversVault();
      await loadGovernance();
    } catch (err) {
      showToast(err.message);
    }
  }

  // Navigation tabs
  document.querySelectorAll('.nav-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));
      document.querySelectorAll('.view').forEach((v) => v.classList.remove('active'));
      btn.classList.add('active');
      document.getElementById(`view-${btn.dataset.view}`).classList.add('active');
    });
  });

  document.getElementById('refreshAllBtn').addEventListener('click', refreshAll);
  roleSelect.addEventListener('change', () => {
    connectSse();
    refreshAll();
  });
  periodSelect.addEventListener('change', refreshAll);

  document.getElementById('runRadarBtn').addEventListener('click', async () => {
    try {
      const r = await api('/api/radar/run', { method: 'POST', body: { periodKey: periodSelect.value, force: true } });
      showToast(`Posture Radar WFPS1 signed — Score ${r.score} (${r.grade})`);
      refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('toggleFreezeBtn').addEventListener('click', async () => {
    try {
      const ov = await api(`/api/overview?period=${encodeURIComponent(periodSelect.value)}`);
      const next = !ov.globalFreeze.active;
      await api('/api/governance/freeze', { method: 'POST', body: { active: next, reason: next ? 'Recall / CPA Audit Freeze' : 'Cleared' } });
      showToast(next ? 'Global Audit Freeze ENABLED' : 'Global Audit Freeze CLEARED');
      refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('lintPolicyBtn').addEventListener('click', async () => {
    try {
      const lint = await api('/api/policies/lint', {
        method: 'POST',
        body: {
          accountingType: document.getElementById('polType').value,
          consumerProduct: document.getElementById('polConsumer').value === 'true',
          durationMonths: Number(document.getElementById('polMonths').value),
          expectedFailureRateBps: Number(document.getElementById('polFailBps').value),
          expectedClaimCostCents: Number(document.getElementById('polCostCents').value),
          supplierRecoveryBps: Number(document.getElementById('polRecoveryBps').value),
          termsText: document.getElementById('polTerms').value,
        },
      });
      const box = document.getElementById('lintPreview');
      clearEl(box);
      box.appendChild(createPill(lint.passed ? 'LINT PASSED' : `BLOCKED (${lint.blockerCount} blockers)`, lint.passed ? 'ok' : 'danger'));
      for (const f of lint.findings) {
        box.appendChild(createEl('div', 'sse-item', `${f.severity} [${f.code}]: ${f.message}`));
      }
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('policyForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('/api/policies', {
        method: 'POST',
        body: {
          name: document.getElementById('polName').value,
          skuPrefix: document.getElementById('polSku').value,
          accountingType: document.getElementById('polType').value,
          consumerProduct: document.getElementById('polConsumer').value === 'true',
          durationMonths: Number(document.getElementById('polMonths').value),
          expectedFailureRateBps: Number(document.getElementById('polFailBps').value),
          expectedClaimCostCents: Number(document.getElementById('polCostCents').value),
          supplierRecoveryBps: Number(document.getElementById('polRecoveryBps').value),
          termsText: document.getElementById('polTerms').value,
        },
      });
      showToast('Draft warranty policy created');
      refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('serialForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('/api/serials', {
        method: 'POST',
        body: {
          serialNumber: document.getElementById('serNumber').value,
          sku: document.getElementById('serSku').value,
          lotCode: document.getElementById('serLot').value,
          policyId: document.getElementById('serPolicy').value,
          customerId: document.getElementById('serCustomer').value,
          country: document.getElementById('serCountry').value,
          salePriceCents: Number(document.getElementById('serPrice').value),
        },
      });
      showToast('Serialized unit registered');
      refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('claimForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const c = await api('/api/claims', {
        method: 'POST',
        body: {
          serialNumber: document.getElementById('clmSerial').value,
          claimCountry: document.getElementById('clmCountry').value,
          failureCode: document.getElementById('clmFailure').value,
          invoiceNumber: document.getElementById('clmInvoice').value,
          estimatedCostCents: Number(document.getElementById('clmEstCost').value),
          symptomDescription: document.getElementById('clmSymptom').value,
          periodKey: periodSelect.value,
        },
      });
      showToast(`Submitted ${c.rmaNumber} (${c.status}, Fraud Score: ${c.fraud.score})`);
      refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('prepareReserveBtn').addEventListener('click', async () => {
    try {
      await api('/api/reserves/prepare', { method: 'POST', body: { periodKey: periodSelect.value } });
      showToast(`Prepared ASC 460 roll-forward for ${periodSelect.value}`);
      refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('certifyReserveBtn').addEventListener('click', async () => {
    try {
      await api(`/api/reserves/${encodeURIComponent(periodSelect.value)}/certify`, { method: 'POST', body: {} });
      showToast(`Certified & locked ${periodSelect.value} (WFRS1)`);
      refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('waiverForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('/api/waivers', {
        method: 'POST',
        body: {
          waiverType: document.getElementById('waivType').value,
          serialNumber: document.getElementById('waivSerial').value || undefined,
          lotCode: document.getElementById('waivLot').value || undefined,
          reason: document.getElementById('waivReason').value,
        },
      });
      showToast('Waiver requested (awaiting Dual-Control approval)');
      refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('vaultForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('/api/vault/documents', {
        method: 'POST',
        body: {
          customerId: document.getElementById('vCustomer').value,
          serialNumber: document.getElementById('vSerial').value,
          title: document.getElementById('vTitle').value,
          content: document.getElementById('vContent').value,
        },
      });
      showToast('Document encrypted with AES-256-GCM AAD');
      refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('rotateKekBtn').addEventListener('click', async () => {
    try {
      const r = await api('/api/vault/rotate-kek', { method: 'POST', body: {} });
      showToast(`Vault KEK rotated to ${r.activeKekId}`);
      refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('rotateJwksBtn').addEventListener('click', async () => {
    try {
      const r = await api('/api/security/rotate-keys', { method: 'POST', body: {} });
      showToast(`Ed25519 JWKS rotated — active kid: ${r.activeKid}`);
      refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('inviteForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const inv = await api('/api/portal/invites', {
        method: 'POST',
        body: { customerId: document.getElementById('invCustomer').value, pin: document.getElementById('invPin').value },
      });
      showToast(`Created invite ${inv.id}`);
      refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('webhookForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('/api/webhooks', {
        method: 'POST',
        body: { name: document.getElementById('whName').value, url: document.getElementById('whUrl').value, events: ['*'] },
      });
      showToast('Webhook registered');
      refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  async function downloadCsv(url, filename) {
    const res = await fetch(url, { headers: { 'X-API-Key': roleSelect.value } });
    if (!res.ok) {
      showToast(`Export failed: HTTP ${res.status}`);
      return;
    }
    const blob = await res.blob();
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
  }

  document.getElementById('exportClaimsBtn').addEventListener('click', () => downloadCsv('/api/exports/claims.csv', 'warrantyforge-claims.csv'));
  document.getElementById('exportJeBtn').addEventListener('click', () => downloadCsv(`/api/exports/reserve-je.csv?period=${encodeURIComponent(periodSelect.value)}`, `warrantyforge-je-${periodSelect.value}.csv`));

  connectSse();
  refreshAll();
})();
