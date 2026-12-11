'use strict';

(function () {
  let apiKey = 'lf_adm_demo_admin_key_71leaseforge';
  let cachedEntities = [];
  let cachedLeases = [];

  const $ = (id) => document.getElementById(id);

  function fmtMoney(cents) {
    const n = Number(cents || 0);
    const neg = n < 0;
    return `${neg ? '-' : ''}$${(Math.abs(n) / 100).toLocaleString('en-US', {
      minimumFractionDigits: 2,
      maximumFractionDigits: 2,
    })}`;
  }

  function showToast(msg) {
    const el = $('statusToast');
    if (!el) return;
    el.textContent = msg;
    el.classList.remove('hidden');
  }

  function clearEl(el) {
    while (el && el.firstChild) el.removeChild(el.firstChild);
  }

  function addCell(tr, text) {
    const td = document.createElement('td');
    td.textContent = text === null || text === undefined ? '' : String(text);
    tr.appendChild(td);
    return td;
  }

  async function apiFetch(route, options = {}) {
    const headers = Object.assign({ Accept: 'application/json' }, options.headers || {});
    if (apiKey) headers.Authorization = `Bearer ${apiKey}`;
    if (options.body && !headers['Content-Type']) {
      headers['Content-Type'] = 'application/json';
    }
    const res = await fetch(route, Object.assign({}, options, { headers }));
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

  function populateSelect(selectEl, items, valueKey, labelFn) {
    if (!selectEl) return;
    const prev = selectEl.value;
    clearEl(selectEl);
    for (const item of items) {
      const opt = document.createElement('option');
      opt.value = item[valueKey];
      opt.textContent = labelFn(item);
      selectEl.appendChild(opt);
    }
    if (prev && items.some((x) => x[valueKey] === prev)) {
      selectEl.value = prev;
    }
  }

  function switchView(viewName) {
    document.querySelectorAll('.nav-btn').forEach((b) => {
      b.classList.toggle('active', b.dataset.view === viewName);
    });
    document.querySelectorAll('.view-panel').forEach((p) => {
      p.classList.toggle('active', p.id === `view-${viewName}`);
    });
  }

  async function refreshAll() {
    try {
      const period = $('periodInput').value.trim() || '2026-12';
      const [overview, entRes, lseRes, closesRes, vaultRes] = await Promise.all([
        apiFetch(`/api/overview?asOfPeriodYm=${encodeURIComponent(period)}`),
        apiFetch('/api/entities'),
        apiFetch('/api/leases'),
        apiFetch('/api/period-closes'),
        apiFetch('/api/vault/artifacts'),
      ]);

      cachedEntities = entRes.entities || [];
      cachedLeases = lseRes.leases || [];

      renderOverview(overview);
      renderLeases(cachedLeases);
      renderCloses(closesRes.periodCloses || []);
      renderVault(vaultRes.artifacts || []);

      ['leaseEntityId', 'jeEntitySelect', 'fnEntitySelect', 'inviteEntitySelect'].forEach((id) => {
        populateSelect($(id), cachedEntities, 'id', (e) => `${e.name} (${e.defaultStandard})`);
      });
      ['scheduleLeaseSelect', 'modLeaseSelect'].forEach((id) => {
        populateSelect($(id), cachedLeases, 'id', (l) => `${l.contractCode} — ${l.name} (${l.classification})`);
      });

      showToast(`Connected as ${overview.actor.name} (${overview.actor.role}) | Period ${period}`);
    } catch (err) {
      showToast(`Error: ${err.message}`);
    }
  }

  function renderOverview(data) {
    const kpiBox = $('overviewKpis');
    clearEl(kpiBox);
    const items = [
      ['Total ROU Assets', fmtMoney(data.kpis.totalRouAssetCents)],
      ['Total Lease Liability', fmtMoney(data.kpis.totalLeaseLiabilityCents)],
      ['Active Leases', `${data.kpis.activeLeases} / ${data.kpis.leaseCount}`],
      ['Locked Period Closes', String(data.kpis.lockedCloses)],
      ['Pending Modifications', String(data.kpis.pendingModifications)],
      ['Audit Chain', data.kpis.auditChainValid ? 'VERIFIED' : 'BROKEN'],
    ];
    for (const [label, val] of items) {
      const card = document.createElement('div');
      card.className = 'card';
      const l = document.createElement('div');
      l.className = 'kpi-label';
      l.textContent = label;
      const v = document.createElement('div');
      v.className = 'kpi-val';
      v.textContent = val;
      card.appendChild(l);
      card.appendChild(v);
      kpiBox.appendChild(card);
    }

    const tbody = $('overviewEntitiesBody');
    clearEl(tbody);
    for (const fn of data.entityFootnotes || []) {
      const tr = document.createElement('tr');
      addCell(tr, fn.entityName);
      addCell(tr, fn.standard);
      addCell(tr, fn.leaseCount);
      addCell(tr, fmtMoney(fn.balanceSheetSummary.totalRouAssetCents));
      addCell(tr, fmtMoney(fn.balanceSheetSummary.totalLeaseLiabilityCents));
      addCell(tr, `${fn.weightedAverages.combinedRemainingTermMonths} mo`);
      addCell(tr, `${(fn.weightedAverages.combinedDiscountRateBps / 100).toFixed(2)}%`);
      addCell(tr, fn.maturityAnalysis.reconcilesExactToBalanceSheet ? 'EXACT ZERO-DRIFT' : 'CHECK');
      tbody.appendChild(tr);
    }
  }

  function renderLeases(leases) {
    const tbody = $('leasesTableBody');
    clearEl(tbody);
    for (const l of leases) {
      const tr = document.createElement('tr');
      addCell(tr, l.contractCode);
      addCell(tr, l.name);
      addCell(tr, l.entityId);
      addCell(tr, l.standard);
      addCell(tr, l.classification);
      addCell(tr, `${l.termMonths} mo`);
      addCell(tr, `${(l.ibrBps / 100).toFixed(2)}%`);
      addCell(tr, fmtMoney(l.initialRouAssetCents));
      addCell(tr, fmtMoney(l.initialLiabilityCents));
      addCell(tr, `${l.status} (v${l.version})`);
      tbody.appendChild(tr);
    }
  }

  function renderCloses(closes) {
    const tbody = $('closesTableBody');
    clearEl(tbody);
    for (const c of closes) {
      const tr = document.createElement('tr');
      addCell(tr, c.id);
      addCell(tr, c.entityId);
      addCell(tr, c.periodYm);
      addCell(tr, c.entryCount);
      addCell(tr, fmtMoney(c.grandTotalDebitCents));
      addCell(tr, c.preparedBy);
      addCell(tr, c.status);
      const td = document.createElement('td');
      if (c.status === 'PENDING_LOCK') {
        const btn = document.createElement('button');
        btn.className = 'secondary';
        btn.type = 'button';
        btn.textContent = 'Approve & Lock';
        btn.addEventListener('click', async () => {
          try {
            await apiFetch(`/api/period-closes/${encodeURIComponent(c.id)}/lock`, { method: 'POST' });
            showToast(`Locked period ${c.periodYm}`);
            refreshAll();
          } catch (err) {
            showToast(`Lock failed: ${err.message}`);
          }
        });
        td.appendChild(btn);
      } else {
        td.textContent = c.approvedBy || 'Locked';
      }
      tr.appendChild(td);
      tbody.appendChild(tr);
    }
  }

  function renderVault(artifacts) {
    const tbody = $('vaultTableBody');
    clearEl(tbody);
    for (const a of artifacts) {
      const tr = document.createElement('tr');
      addCell(tr, a.id);
      addCell(tr, a.entityId);
      addCell(tr, a.filename);
      addCell(tr, a.category);
      addCell(tr, a.legalHold ? '7-YR HOLD' : 'NONE');
      addCell(tr, a.shredded ? 'SHREDDED' : 'ENCRYPTED');
      tbody.appendChild(tr);
    }
  }

  function collectLeasePayload() {
    return {
      entityId: $('leaseEntityId').value,
      contractCode: $('leaseCode').value.trim(),
      name: $('leaseName').value.trim(),
      lessorName: $('leaseLessor').value.trim(),
      standard: $('leaseStandard').value,
      commencementDate: $('leaseStart').value.trim(),
      termMonths: Number($('leaseTerm').value),
      monthlyPaymentCents: Number($('leasePayment').value),
      ibrBps: Number($('leaseIbr').value),
      paymentTiming: $('leaseTiming').value,
      fairValueCents: Number($('leaseFairValue').value || 0),
      remainingEconomicLifeMonths: Number($('leaseEcoLife').value || 0),
    };
  }

  function collectModPayload() {
    return {
      modificationType: $('modType').value,
      effectivePeriod: Number($('modPeriod').value),
      newIbrBps: Number($('modIbr').value),
      newRemainingTermMonths: Number($('modRemainingTerm').value),
      newMonthlyPaymentCents: Number($('modNewPayment').value),
      scopeReductionBps: Number($('modScopeBps').value),
      impairmentWriteDownCents: Number($('modImpairment').value),
      reason: $('modReason').value.trim(),
    };
  }

  document.addEventListener('DOMContentLoaded', () => {
    $('apiKeyInput').value = apiKey;

    document.querySelectorAll('.nav-btn').forEach((btn) => {
      btn.addEventListener('click', () => switchView(btn.dataset.view));
    });

    $('connectBtn').addEventListener('click', () => {
      apiKey = $('apiKeyInput').value.trim();
      refreshAll();
    });

    $('classifyBtn').addEventListener('click', async () => {
      try {
        const res = await apiFetch('/api/classify', {
          method: 'POST',
          body: JSON.stringify(collectLeasePayload()),
        });
        const pre = $('classifyOutput');
        pre.textContent = JSON.stringify(res, null, 2);
        pre.classList.remove('hidden');
      } catch (err) {
        showToast(`Classify error: ${err.message}`);
      }
    });

    $('leaseForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const created = await apiFetch('/api/leases', {
          method: 'POST',
          body: JSON.stringify(collectLeasePayload()),
        });
        showToast(`Created lease ${created.contractCode} (${created.classification})`);
        refreshAll();
      } catch (err) {
        showToast(`Create lease error: ${err.message}`);
      }
    });

    $('loadScheduleBtn').addEventListener('click', async () => {
      try {
        const id = $('scheduleLeaseSelect').value;
        const lease = await apiFetch(`/api/leases/${encodeURIComponent(id)}`);
        const tbody = $('scheduleRowsBody');
        clearEl(tbody);
        for (const r of lease.schedule || []) {
          const tr = document.createElement('tr');
          addCell(tr, r.period);
          addCell(tr, r.periodYm);
          addCell(tr, fmtMoney(r.cashPaymentCents));
          addCell(tr, fmtMoney(r.beginningLiabilityCents));
          addCell(tr, fmtMoney(r.interestExpenseCents));
          addCell(tr, fmtMoney(r.endingLiabilityCents));
          addCell(tr, fmtMoney(r.shortTermLiabilityCents));
          addCell(tr, fmtMoney(r.longTermLiabilityCents));
          addCell(tr, fmtMoney(r.rouAmortizationCents));
          addCell(tr, fmtMoney(r.endingRouAssetCents));
          addCell(tr, fmtMoney(r.totalLeaseExpenseCents));
          tbody.appendChild(tr);
        }
      } catch (err) {
        showToast(`Schedule error: ${err.message}`);
      }
    });

    $('verifyScheduleCertBtn').addEventListener('click', async () => {
      try {
        const id = $('scheduleLeaseSelect').value;
        const lease = await apiFetch(`/api/leases/${encodeURIComponent(id)}`);
        const verified = await apiFetch('/api/certificates/verify', {
          method: 'POST',
          body: JSON.stringify({ token: lease.scheduleCertificate.token }),
        });
        const pre = $('scheduleCertOutput');
        pre.textContent = JSON.stringify(verified, null, 2);
        pre.classList.remove('hidden');
      } catch (err) {
        showToast(`Verify error: ${err.message}`);
      }
    });

    $('previewModBtn').addEventListener('click', async () => {
      try {
        const id = $('modLeaseSelect').value;
        const res = await apiFetch(`/api/leases/${encodeURIComponent(id)}/modifications/preview`, {
          method: 'POST',
          body: JSON.stringify(collectModPayload()),
        });
        const pre = $('modOutput');
        pre.textContent = JSON.stringify(
          Object.assign({}, res, { combinedRowsCount: res.combinedRows.length, combinedRows: undefined }),
          null,
          2
        );
        pre.classList.remove('hidden');
      } catch (err) {
        showToast(`Preview error: ${err.message}`);
      }
    });

    $('modForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const id = $('modLeaseSelect').value;
        const res = await apiFetch(`/api/leases/${encodeURIComponent(id)}/modifications`, {
          method: 'POST',
          body: JSON.stringify(collectModPayload()),
        });
        const pre = $('modOutput');
        pre.textContent = JSON.stringify(res.modification, null, 2);
        pre.classList.remove('hidden');
        showToast(`Modification ${res.modification.id}: ${res.modification.status}`);
        refreshAll();
      } catch (err) {
        showToast(`Modification error: ${err.message}`);
      }
    });

    $('loadJeBtn').addEventListener('click', async () => {
      try {
        const entityId = $('jeEntitySelect').value;
        const periodYm = $('jePeriodInput').value.trim();
        const batch = await apiFetch(
          `/api/journal-entries?entityId=${encodeURIComponent(entityId)}&periodYm=${encodeURIComponent(periodYm)}`
        );
        const pre = $('jeSummaryOutput');
        pre.textContent = `Period: ${batch.periodYm} | Entries: ${batch.entryCount} | Total Dr: ${fmtMoney(batch.grandTotalDebitCents)} | Total Cr: ${fmtMoney(batch.grandTotalCreditCents)} | Zero-Drift: ${batch.trialBalanceZeroDrift}`;
        pre.classList.remove('hidden');
        const tbody = $('jeTableBody');
        clearEl(tbody);
        for (const je of batch.entries || []) {
          for (const line of je.lines) {
            const tr = document.createElement('tr');
            addCell(tr, je.id);
            addCell(tr, je.contractCode);
            addCell(tr, je.entryType);
            addCell(tr, `${line.account} ${line.accountName}`);
            addCell(tr, line.debitCents ? fmtMoney(line.debitCents) : '');
            addCell(tr, line.creditCents ? fmtMoney(line.creditCents) : '');
            addCell(tr, line.memo);
            tbody.appendChild(tr);
          }
        }
      } catch (err) {
        showToast(`JE error: ${err.message}`);
      }
    });

    $('submitCloseBtn').addEventListener('click', async () => {
      try {
        const entityId = $('jeEntitySelect').value;
        const periodYm = $('jePeriodInput').value.trim();
        const closeRec = await apiFetch('/api/period-closes', {
          method: 'POST',
          body: JSON.stringify({ entityId, periodYm, notes: 'Submitted from LeaseForge Studio' }),
        });
        showToast(`Submitted close ${closeRec.id} (${closeRec.status})`);
        refreshAll();
      } catch (err) {
        showToast(`Close submit error: ${err.message}`);
      }
    });

    $('loadFootnotesBtn').addEventListener('click', async () => {
      try {
        const entityId = $('fnEntitySelect').value;
        const asOfPeriodYm = $('fnPeriodInput').value.trim();
        const fn = await apiFetch(
          `/api/footnotes?entityId=${encodeURIComponent(entityId)}&asOfPeriodYm=${encodeURIComponent(asOfPeriodYm)}`
        );
        const pre = $('footnotesOutput');
        pre.textContent = JSON.stringify(fn, null, 2);
        pre.classList.remove('hidden');
      } catch (err) {
        showToast(`Footnotes error: ${err.message}`);
      }
    });

    $('runRadarBtn').addEventListener('click', async () => {
      try {
        const entityId = $('fnEntitySelect').value;
        const asOfPeriodYm = $('fnPeriodInput').value.trim();
        const sweep = await apiFetch('/api/radar/sweep', {
          method: 'POST',
          body: JSON.stringify({ entityId, asOfPeriodYm }),
        });
        const pre = $('footnotesOutput');
        pre.textContent = JSON.stringify(sweep, null, 2);
        pre.classList.remove('hidden');
        showToast(`Radar sweep completed (${sweep.alerts.length} alerts)`);
      } catch (err) {
        showToast(`Radar error: ${err.message}`);
      }
    });

    $('rotateKekBtn').addEventListener('click', async () => {
      try {
        const res = await apiFetch('/api/vault/rotate-kek', { method: 'POST' });
        showToast(`Rotated Vault KEK to ${res.activeKekId} (${res.rewrappedDeks} DEKs re-wrapped)`);
      } catch (err) {
        showToast(`KEK rotate error: ${err.message}`);
      }
    });

    $('portalInviteForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const inv = await apiFetch('/api/portal/invites', {
          method: 'POST',
          body: JSON.stringify({
            entityId: $('inviteEntitySelect').value,
            auditorFirm: $('inviteFirm').value.trim(),
            auditorEmail: $('inviteEmail').value.trim(),
            pin: $('invitePin').value.trim(),
            asOfPeriodYm: $('periodInput').value.trim() || '2026-12',
          }),
        });
        const pre = $('inviteOutput');
        pre.textContent = JSON.stringify(inv, null, 2);
        pre.classList.remove('hidden');
      } catch (err) {
        showToast(`Invite error: ${err.message}`);
      }
    });

    $('verifyAuditBtn').addEventListener('click', async () => {
      try {
        const res = await apiFetch('/api/audit/verify');
        const pre = $('govOutput');
        pre.textContent = JSON.stringify(res, null, 2);
        pre.classList.remove('hidden');
      } catch (err) {
        showToast(`Audit error: ${err.message}`);
      }
    });

    $('rotateJwksBtn').addEventListener('click', async () => {
      try {
        const res = await apiFetch('/api/security/rotate-jwks', { method: 'POST' });
        const pre = $('govOutput');
        pre.textContent = JSON.stringify(res, null, 2);
        pre.classList.remove('hidden');
      } catch (err) {
        showToast(`JWKS rotate error: ${err.message}`);
      }
    });

    $('evalGateBtn').addEventListener('click', async () => {
      try {
        const entityId = cachedEntities[0] ? cachedEntities[0].id : 'ent_us_hq';
        const periodYm = $('periodInput').value.trim() || '2026-12';
        const res = await apiFetch('/api/gate/close', {
          method: 'POST',
          body: JSON.stringify({ entityId, periodYm }),
        });
        const pre = $('govOutput');
        pre.textContent = JSON.stringify(res, null, 2);
        pre.classList.remove('hidden');
      } catch (err) {
        showToast(`Gate error: ${err.message}`);
      }
    });

    $('exportSchedulesCsvBtn').addEventListener('click', async () => {
      try {
        const res = await fetch('/api/exports/schedules.csv', {
          headers: { Authorization: `Bearer ${apiKey}` },
        });
        const blob = await res.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = 'leaseforge-schedules.csv';
        a.click();
        URL.revokeObjectURL(url);
      } catch (err) {
        showToast(`Export CSV error: ${err.message}`);
      }
    });

    $('exportAuditPackBtn').addEventListener('click', async () => {
      try {
        const entityId = cachedEntities[0] ? cachedEntities[0].id : 'ent_us_hq';
        const periodYm = $('periodInput').value.trim() || '2026-12';
        const res = await fetch(
          `/api/exports/audit-pack.html?entityId=${encodeURIComponent(entityId)}&asOfPeriodYm=${encodeURIComponent(periodYm)}`,
          { headers: { Authorization: `Bearer ${apiKey}` } }
        );
        const html = await res.text();
        const blob = new Blob([html], { type: 'text/html' });
        window.open(URL.createObjectURL(blob), '_blank', 'noopener');
      } catch (err) {
        showToast(`Export HTML error: ${err.message}`);
      }
    });

    refreshAll();
  });
})();
