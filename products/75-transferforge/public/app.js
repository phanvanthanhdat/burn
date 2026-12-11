(function () {
  'use strict';

  const state = {
    apiKey: 'tp_adm_demo_master_key_0001',
    period: '2026-Q3',
    frozen: false,
    entities: [],
    sse: null,
  };

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function fmtUsd(cents) {
    const n = Number(cents || 0);
    const sign = n < 0 ? '-' : '';
    return `${sign}$${(Math.abs(n) / 100).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
  }

  function fmtBps(bps) {
    return `${(Number(bps || 0) / 100).toFixed(2)}%`;
  }

  function showStatus(msg, isError) {
    const banner = document.getElementById('status-banner');
    banner.textContent = msg;
    banner.className = isError ? 'status-banner error' : 'status-banner';
  }

  async function api(path, options) {
    const opts = options || {};
    const headers = Object.assign({ Authorization: `Bearer ${state.apiKey}` }, opts.headers || {});
    if (opts.body !== undefined) {
      headers['Content-Type'] = 'application/json';
    }
    const res = await fetch(path, {
      method: opts.method || 'GET',
      headers,
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(data.error || `HTTP ${res.status}`);
      err.code = data.code || 'HTTP_ERROR';
      throw err;
    }
    return data;
  }

  function addRow(tbody, cells) {
    const tr = document.createElement('tr');
    for (const c of cells) {
      const td = document.createElement('td');
      if (c instanceof Node) td.appendChild(c);
      else td.textContent = String(c === undefined || c === null ? '' : c);
      tr.appendChild(td);
    }
    tbody.appendChild(tr);
  }

  function makeBadge(text, kind) {
    return el('span', `badge badge-${kind}`, text);
  }

  function updateExportLinks() {
    const q = `?period=${encodeURIComponent(state.period)}&apiKey=${encodeURIComponent(state.apiKey)}`;
    document.getElementById('link-csv-tx').href = `/api/exports/transactions.csv${q}`;
    document.getElementById('link-csv-elim').href = `/api/exports/eliminations.csv${q}`;
    document.getElementById('link-csv-cbcr').href = `/api/exports/cbcr.csv${q}`;
    document.getElementById('link-html-lf').href = `/api/exports/local-file.html${q}`;
  }

  function connectSse() {
    if (state.sse) state.sse.close();
    const feed = document.getElementById('sse-feed');
    const es = new EventSource(`/api/events?apiKey=${encodeURIComponent(state.apiKey)}`);
    state.sse = es;
    es.onmessage = (ev) => {
      feed.textContent = `${new Date().toISOString()} | ${ev.data}\n${feed.textContent}`.slice(0, 3000);
    };
    es.addEventListener('connected', (ev) => {
      feed.textContent = `Connected SSE: ${ev.data}\n`;
    });
  }

  async function refreshAll() {
    state.apiKey = document.getElementById('ctrl-api-key').value.trim();
    state.period = document.getElementById('ctrl-period').value.trim() || '2026-Q3';
    updateExportLinks();

    try {
      const [me, summary, cbcr, entRes, agrRes, bmRes, txRes, elim, waiversRes, radarRes, vaultRes, invRes, auditRes] =
        await Promise.all([
          api('/api/me'),
          api('/api/portfolio/summary'),
          api(`/api/cbcr?period=${encodeURIComponent(state.period)}`),
          api('/api/entities'),
          api('/api/agreements'),
          api('/api/benchmarks'),
          api(`/api/transactions?period=${encodeURIComponent(state.period)}`),
          api(`/api/eliminations?period=${encodeURIComponent(state.period)}`),
          api('/api/waivers'),
          api('/api/radar/sweeps'),
          api('/api/vault/artifacts'),
          api('/api/portal/invites'),
          api('/api/audit'),
        ]);

      state.frozen = Boolean(summary.globalAuditFreeze);
      state.entities = entRes.entities || [];
      document.getElementById('actor-banner').textContent =
        `Signed in as ${me.name} (${me.role}) | Period: ${state.period} | Freeze: ${state.frozen ? 'ACTIVE' : 'OFF'}`;

      // KPIs
      const kpiGrid = document.getElementById('kpi-grid');
      clear(kpiGrid);
      const kpis = [
        ['Arm\'s-Length Score', fmtBps(summary.complianceScoreBps), `${summary.armsLengthCount}/${summary.transactionCount} In IQR`],
        ['Intercompany Volume', fmtUsd(summary.totalGrossVolumeUsdCents), `${summary.agreementCount} Active Agreements`],
        ['Tax Adjustment Exposure', fmtUsd(summary.totalTaxExposureUsdCents), `Penalties: ${fmtUsd(summary.totalPenaltyExposureUsdCents)}`],
        ['Net Wire Settlement', fmtUsd(elim.totalNetSettlementUsdCents), `Netting Saved: ${fmtUsd(elim.totalNettingSavingsUsdCents)}`],
        ['Zero-Drift Balance', elim.zeroDrift ? 'BALANCED' : 'DRIFT', `JEs: ${elim.journalEntries.length}`],
      ];
      for (const [label, value, sub] of kpis) {
        const card = el('div', 'kpi-card');
        card.appendChild(el('div', 'kpi-label', label));
        card.appendChild(el('div', 'kpi-value', value));
        card.appendChild(el('div', 'kpi-sub', sub));
        kpiGrid.appendChild(card);
      }

      // CbCR Table
      const cbcrBody = document.getElementById('cbcr-body');
      clear(cbcrBody);
      for (const j of cbcr.jurisdictions || []) {
        addRow(cbcrBody, [
          `${j.country} (${j.countryName})`,
          j.regime,
          j.headcount,
          fmtUsd(j.thirdPartyRevenueUsdCents),
          fmtUsd(j.relatedPartyRevenueUsdCents),
          makeBadge(j.localFileRequired ? 'REQUIRED' : 'EXEMPT', j.localFileRequired ? 'warn' : 'ok'),
        ]);
      }

      // Radar Sweeps
      const radarBody = document.getElementById('radar-body');
      clear(radarBody);
      for (const s of (radarRes.sweeps || []).slice(0, 8)) {
        addRow(radarBody, [
          s.ts.slice(0, 19),
          fmtBps(s.complianceScoreBps),
          s.outOfRangeCount,
          fmtUsd(s.totalTaxExposureUsdCents),
        ]);
      }

      // Entities & Agreements
      const entBody = document.getElementById('entities-body');
      clear(entBody);
      for (const e of entRes.entities || []) {
        addRow(entBody, [e.id, e.name, e.country, e.functionalProfile, fmtBps(e.citRateBps), e.currency]);
      }

      const agrBody = document.getElementById('agreements-body');
      const txAgrSel = document.getElementById('tx-agreement');
      clear(agrBody);
      clear(txAgrSel);
      for (const a of agrRes.agreements || []) {
        addRow(agrBody, [a.id, a.title, a.method, fmtBps(a.contractedRateBps), fmtBps(a.whtRateBps), a.benchmarkId]);
        const opt = el('option', '', `${a.id} — ${a.title}`);
        opt.value = a.id;
        txAgrSel.appendChild(opt);
      }

      // Benchmarks
      const bmBody = document.getElementById('benchmarks-body');
      clear(bmBody);
      for (const b of bmRes.benchmarks || []) {
        const btn = el('button', 'btn btn-secondary btn-sm', b.status === 'SEALED' ? 'Sealed' : 'Seal (TPBM1)');
        btn.type = 'button';
        btn.disabled = b.status === 'SEALED';
        btn.addEventListener('click', async () => {
          try {
            await api(`/api/benchmarks/${encodeURIComponent(b.id)}/seal`, { method: 'POST', body: {} });
            showStatus(`Benchmark ${b.id} sealed with Ed25519 TPBM1 certificate`, false);
            refreshAll();
          } catch (err) {
            showStatus(`${err.code}: ${err.message}`, true);
          }
        });
        addRow(bmBody, [
          b.id,
          b.title,
          b.method,
          `${fmtBps(b.stats.q1Bps)} / ${fmtBps(b.stats.medianBps)} / ${fmtBps(b.stats.q3Bps)}`,
          makeBadge(b.status, b.status === 'SEALED' ? 'ok' : 'warn'),
          btn,
        ]);
      }

      // Transactions
      const txBody = document.getElementById('txs-body');
      clear(txBody);
      for (const t of txRes.transactions || []) {
        const verdictKind = t.benchmarkEval.verdict === 'ARMS_LENGTH' ? 'ok' : 'danger';
        const btn = el('button', 'btn btn-secondary btn-sm', t.benchmarkEval.inIqr ? 'Balanced' : 'Apply Median True-Up');
        btn.type = 'button';
        btn.disabled = t.benchmarkEval.inIqr && t.eliminationDriftUsdCents === 0;
        btn.addEventListener('click', async () => {
          try {
            await api(`/api/transactions/${encodeURIComponent(t.id)}/true-up`, {
              method: 'POST',
              body: { reason: 'Year-end OECD median true-up via Command Studio' },
            });
            showStatus(`Applied OECD median true-up on ${t.id}`, false);
            refreshAll();
          } catch (err) {
            showStatus(`${err.code}: ${err.message}`, true);
          }
        });
        addRow(txBody, [
          t.id,
          t.period,
          t.method,
          fmtUsd(t.billedUsdCents),
          fmtBps(t.actualPliBps),
          `[${fmtBps(t.benchmarkEval.q1Bps)} - ${fmtBps(t.benchmarkEval.q3Bps)}]`,
          makeBadge(t.benchmarkEval.verdict, verdictKind),
          btn,
        ]);
      }

      // Netting & Eliminations
      document.getElementById('elim-summary').textContent =
        `Period ${elim.period} | Gross: ${fmtUsd(elim.totalGrossVolumeUsdCents)} | WHT: ${fmtUsd(elim.totalWhtUsdCents)} | Net Wire Transfers: ${fmtUsd(elim.totalNetSettlementUsdCents)} | Zero-Drift: ${elim.zeroDrift ? 'YES' : 'NO'}`;
      const netBody = document.getElementById('netting-body');
      clear(netBody);
      for (const n of elim.nettingSettlements || []) {
        addRow(netBody, [
          n.payerName,
          n.payeeName,
          fmtUsd(n.grossPairCashUsdCents),
          fmtUsd(n.netWireTransferUsdCents),
          fmtUsd(n.nettingSavingsUsdCents),
        ]);
      }

      const jesBody = document.getElementById('jes-body');
      clear(jesBody);
      for (const je of elim.journalEntries || []) {
        addRow(jesBody, [
          je.jeId,
          je.category,
          je.debitAccount,
          je.creditAccount,
          fmtUsd(je.debitUsdCents),
          fmtUsd(je.creditUsdCents),
          makeBadge(je.balanced ? 'BALANCED' : 'DRIFT', je.balanced ? 'ok' : 'danger'),
        ]);
      }

      // Waivers
      const waivBody = document.getElementById('waivers-body');
      clear(waivBody);
      for (const w of waiversRes.waivers || []) {
        const btn = el('button', 'btn btn-secondary btn-sm', w.status === 'PENDING_APPROVAL' ? 'Approve (TPWA1)' : w.status);
        btn.type = 'button';
        btn.disabled = w.status !== 'PENDING_APPROVAL';
        btn.addEventListener('click', async () => {
          try {
            await api(`/api/waivers/${encodeURIComponent(w.id)}/approve`, { method: 'POST', body: {} });
            showStatus(`Waiver ${w.id} approved with TPWA1 seal`, false);
            refreshAll();
          } catch (err) {
            showStatus(`${err.code}: ${err.message}`, true);
          }
        });
        addRow(waivBody, [
          w.id,
          w.period,
          w.oecdBasis,
          makeBadge(w.status, w.status === 'ACTIVE' ? 'ok' : 'warn'),
          btn,
        ]);
      }

      // Vault
      const vaultBody = document.getElementById('vault-body');
      clear(vaultBody);
      for (const a of vaultRes.artifacts || []) {
        addRow(vaultBody, [
          a.id,
          a.filename,
          a.entityId,
          a.legalHold ? '10-YR HOLD' : 'NONE',
          makeBadge(a.shredded ? 'SHREDDED' : 'SEALED', a.shredded ? 'danger' : 'ok'),
        ]);
      }

      // Portal Invites
      const invBody = document.getElementById('invites-body');
      clear(invBody);
      for (const inv of invRes.invites || []) {
        const btn = el('button', 'btn btn-danger btn-sm', inv.status === 'ACTIVE' ? 'Revoke' : 'Revoked');
        btn.type = 'button';
        btn.disabled = inv.status !== 'ACTIVE';
        btn.addEventListener('click', async () => {
          try {
            await api(`/api/portal/invites/${encodeURIComponent(inv.id)}/revoke`, { method: 'POST', body: {} });
            showStatus(`Portal invite ${inv.id} revoked immediately`, false);
            refreshAll();
          } catch (err) {
            showStatus(`${err.code}: ${err.message}`, true);
          }
        });
        addRow(invBody, [
          inv.id,
          `${inv.auditorName} (${inv.auditorFirm})`,
          inv.period,
          makeBadge(inv.status, inv.status === 'ACTIVE' ? 'ok' : 'danger'),
          btn,
        ]);
      }

      // Audit Chain
      document.getElementById('audit-summary').textContent =
        `SHA-256 Chain Integrity: ${auditRes.verification.valid ? 'VALID' : 'BROKEN'} (${auditRes.verification.count} immutable entries)`;
      const auditBody = document.getElementById('audit-body');
      clear(auditBody);
      for (const entry of (auditRes.entries || []).slice(0, 20)) {
        addRow(auditBody, [entry.seq, entry.ts.slice(0, 19), entry.action, entry.actor, entry.targetId || '-']);
      }
    } catch (err) {
      showStatus(`${err.code || 'ERROR'}: ${err.message}`, true);
    }
  }

  function bindEvents() {
    document.querySelectorAll('.nav-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));
        document.querySelectorAll('.view-section').forEach((v) => v.classList.remove('active'));
        btn.classList.add('active');
        document.getElementById(btn.getAttribute('data-view')).classList.add('active');
      });
    });

    document.getElementById('btn-refresh-all').addEventListener('click', () => {
      connectSse();
      refreshAll();
    });

    document.getElementById('btn-run-radar').addEventListener('click', async () => {
      try {
        const res = await api('/api/radar/sweep', { method: 'POST', body: {} });
        showStatus(`Posture radar sweep ${res.id} sealed (TPPS1)`, false);
        refreshAll();
      } catch (err) {
        showStatus(`${err.code}: ${err.message}`, true);
      }
    });

    document.getElementById('btn-toggle-freeze').addEventListener('click', async () => {
      try {
        await api('/api/governance/freeze', {
          method: 'POST',
          body: { frozen: !state.frozen, reason: 'Studio Tax Audit Freeze toggle' },
        });
        showStatus(`Global Tax Audit Freeze ${!state.frozen ? 'ENABLED' : 'RELEASED'}`, false);
        refreshAll();
      } catch (err) {
        showStatus(`${err.code}: ${err.message}`, true);
      }
    });

    document.getElementById('form-entity').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        await api('/api/entities', {
          method: 'POST',
          body: {
            name: document.getElementById('ent-name').value.trim(),
            country: document.getElementById('ent-country').value.trim(),
            functionalProfile: document.getElementById('ent-profile').value,
            currency: document.getElementById('ent-currency').value.trim(),
            citRateBps: Number(document.getElementById('ent-cit').value),
            headcount: Number(document.getElementById('ent-fte').value),
          },
        });
        showStatus('Legal entity registered', false);
        refreshAll();
      } catch (err) {
        showStatus(`${err.code}: ${err.message}`, true);
      }
    });

    document.getElementById('form-benchmark').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const plis = document
          .getElementById('bm-plis')
          .value.split(',')
          .map((x) => Number(x.trim()))
          .filter((x) => Number.isFinite(x));
        await api('/api/benchmarks', {
          method: 'POST',
          body: {
            title: document.getElementById('bm-title').value.trim(),
            method: document.getElementById('bm-method').value,
            databaseSource: document.getElementById('bm-source').value.trim(),
            comparables: plis.map((pliBps, i) => ({ name: `Comparable ${i + 1}`, pliBps, accepted: true })),
          },
        });
        showStatus('OECD IQR benchmark study created (awaiting Dual-Control TPBM1 seal)', false);
        refreshAll();
      } catch (err) {
        showStatus(`${err.code}: ${err.message}`, true);
      }
    });

    document.getElementById('form-tx').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        await api('/api/transactions', {
          method: 'POST',
          body: {
            agreementId: document.getElementById('tx-agreement').value,
            period: document.getElementById('tx-period').value.trim(),
            baseCents: Number(document.getElementById('tx-base').value),
            description: document.getElementById('tx-desc').value.trim(),
          },
        });
        showStatus('Intercompany transaction recorded', false);
        refreshAll();
      } catch (err) {
        showStatus(`${err.code}: ${err.message}`, true);
      }
    });

    document.getElementById('btn-submit-lf').addEventListener('click', async () => {
      try {
        const lf = await api('/api/local-files/submit', { method: 'POST', body: { period: state.period } });
        document.getElementById('gate-output').textContent = JSON.stringify(lf, null, 2);
        showStatus(`Local File ${lf.id} submitted for Dual-Control TPLC1 certification`, false);
        refreshAll();
      } catch (err) {
        showStatus(`${err.code}: ${err.message}`, true);
      }
    });

    document.getElementById('btn-certify-lf').addEventListener('click', async () => {
      try {
        const lf = await api('/api/local-files/certify', { method: 'POST', body: { period: state.period } });
        document.getElementById('gate-output').textContent = JSON.stringify(lf, null, 2);
        showStatus(`Period ${state.period} certified and locked with Ed25519 TPLC1 seal`, false);
        refreshAll();
      } catch (err) {
        showStatus(`${err.code}: ${err.message}`, true);
      }
    });

    document.getElementById('btn-eval-gate').addEventListener('click', async () => {
      try {
        const gate = await api('/api/gate/evaluate', { method: 'POST', body: { period: state.period } });
        document.getElementById('gate-output').textContent = JSON.stringify(gate, null, 2);
        showStatus(`Close gate evaluated: ${gate.decision}`, gate.decision !== 'ALLOW');
      } catch (err) {
        showStatus(`${err.code}: ${err.message}`, true);
      }
    });

    document.getElementById('form-waiver').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        await api('/api/waivers', {
          method: 'POST',
          body: {
            period: state.period,
            targetTxId: document.getElementById('waiv-tx').value.trim() || null,
            oecdBasis: document.getElementById('waiv-basis').value.trim(),
            reason: document.getElementById('waiv-reason').value.trim(),
          },
        });
        showStatus('Exception waiver requested (awaiting independent TPWA1 approval)', false);
        refreshAll();
      } catch (err) {
        showStatus(`${err.code}: ${err.message}`, true);
      }
    });

    document.getElementById('btn-rotate-kek').addEventListener('click', async () => {
      try {
        const res = await api('/api/vault/rotate-kek', { method: 'POST', body: {} });
        showStatus(`Vault KEK rotated to ${res.activeKekId} (${res.rewrappedDeks} DEKs re-wrapped)`, false);
        refreshAll();
      } catch (err) {
        showStatus(`${err.code}: ${err.message}`, true);
      }
    });

    document.getElementById('btn-rotate-jwks').addEventListener('click', async () => {
      try {
        const res = await api('/api/keys/rotate', { method: 'POST', body: {} });
        showStatus(`Ed25519 signing key rotated to ${res.activeKid}`, false);
        refreshAll();
      } catch (err) {
        showStatus(`${err.code}: ${err.message}`, true);
      }
    });

    document.getElementById('form-invite').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const entityIds = state.entities.map((e) => e.id);
        const inv = await api('/api/portal/invites', {
          method: 'POST',
          body: {
            auditorName: document.getElementById('inv-name').value.trim(),
            auditorFirm: document.getElementById('inv-firm').value.trim(),
            period: state.period,
            pin: document.getElementById('inv-pin').value.trim(),
            entityIds: entityIds.length > 0 ? entityIds : ['ent_us_hq'],
          },
        });
        showStatus(`Tax Auditor Invite created: ${inv.id}`, false);
        refreshAll();
      } catch (err) {
        showStatus(`${err.code}: ${err.message}`, true);
      }
    });
  }

  document.addEventListener('DOMContentLoaded', () => {
    bindEvents();
    connectSse();
    refreshAll();
  });
})();
