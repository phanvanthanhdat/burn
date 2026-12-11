(function initChargebackForgeStudio() {
  'use strict';

  const state = {
    apiKey: '',
    eventSource: null,
  };

  function $(id) {
    return document.getElementById(id);
  }

  function setStatus(msg) {
    const banner = $('statusBanner');
    if (banner) banner.textContent = msg;
  }

  function formatMoney(cents, currency) {
    return `${currency || 'USD'} ${((Number(cents) || 0) / 100).toFixed(2)}`;
  }

  function makeEl(tag, className, text) {
    const el = document.createElement(tag);
    if (className) el.className = className;
    if (text !== undefined && text !== null) el.textContent = String(text);
    return el;
  }

  function makeBadge(text, kind) {
    const cls =
      kind === 'ok'
        ? 'badge badge-ok'
        : kind === 'warn'
          ? 'badge badge-warn'
          : kind === 'danger'
            ? 'badge badge-danger'
            : 'badge badge-info';
    return makeEl('span', cls, text);
  }

  function statusKind(val) {
    const s = String(val || '').toUpperCase();
    if (['HEALTHY', 'WON', 'ALLOW', 'APPROVED', 'ACTIVE'].includes(s)) return 'ok';
    if (['WARNING', 'EARLY_WARNING', 'PENDING_APPROVAL', 'EVIDENCE_DRAFTING', 'SUBMITTED'].includes(s)) return 'warn';
    if (['CRITICAL_BREACH', 'EXCESSIVE_VAMP', 'ECM_EXCESSIVE', 'HECM_HIGH_EXCESSIVE', 'BLOCK', 'LOST'].includes(s)) {
      return 'danger';
    }
    return 'info';
  }

  async function apiFetch(routePath, options = {}) {
    const headers = Object.assign({ Accept: 'application/json' }, options.headers || {});
    if (state.apiKey) headers['X-API-Key'] = state.apiKey;
    if (options.body && typeof options.body !== 'string') {
      headers['Content-Type'] = 'application/json';
      options.body = JSON.stringify(options.body);
    }
    const res = await fetch(routePath, Object.assign({}, options, { headers }));
    const text = await res.text();
    let parsed = text;
    try {
      parsed = text ? JSON.parse(text) : {};
    } catch {
      // keep raw text for CSV/HTML
    }
    if (!res.ok) {
      const msg = (parsed && parsed.error) || `HTTP ${res.status}`;
      throw new Error(msg);
    }
    return parsed;
  }

  function renderKpis(overview) {
    const grid = $('kpiGrid');
    const a = overview.analytics || {};
    const items = [
      ['Win Rate', `${((a.winRateBps || 0) / 100).toFixed(1)}%`],
      ['Recovered Revenue', formatMoney(a.totalRecoveredCents || 0)],
      ['Active Exposure', formatMoney(a.activeExposureCents || 0)],
      ['Open Disputes', String(a.openCount || 0)],
      ['Visa CE 3.0 Matches', String(a.ce3QualifiedCount || 0)],
      ['RDR Deflected', String(a.preDisputeDeflectedCount || 0)],
      ['MID Risk Gate', overview.gateSummary ? overview.gateSummary.decision : 'UNKNOWN'],
      ['Audit Chain', overview.auditChain && overview.auditChain.valid ? 'VERIFIED' : 'BROKEN'],
    ];
    const cards = items.map(([label, value]) => {
      const card = makeEl('div', 'card');
      card.appendChild(makeEl('div', 'kpi-label', label));
      card.appendChild(makeEl('div', 'kpi-value', value));
      return card;
    });
    grid.replaceChildren(...cards);
  }

  function renderOverviewVamp(vamps) {
    const tbody = $('overviewVampBody');
    const rows = (vamps || []).map((m) => {
      const tr = document.createElement('tr');
      tr.appendChild(makeEl('td', '', m.merchantId));
      tr.appendChild(makeEl('td', '', `${m.visa.netVampRatioBps} bps (${(m.visa.netVampRatioBps / 100).toFixed(2)}%)`));
      const tdZ = document.createElement('td');
      tdZ.appendChild(makeBadge(m.visa.zone, statusKind(m.visa.zone)));
      tr.appendChild(tdZ);
      tr.appendChild(makeEl('td', '', `${m.mastercard.netEcmRatioBps} bps`));
      const tdS = document.createElement('td');
      tdS.appendChild(makeBadge(m.overallStatus, statusKind(m.overallStatus)));
      tr.appendChild(tdS);
      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  function renderDisputes(disputes) {
    const tbody = $('disputesTableBody');
    const rows = (disputes || []).map((d) => {
      const tr = document.createElement('tr');
      tr.appendChild(makeEl('td', '', d.externalDisputeId));
      tr.appendChild(makeEl('td', '', d.merchantId));
      tr.appendChild(makeEl('td', '', `${d.network} ${d.reasonCode}`));
      tr.appendChild(makeEl('td', '', formatMoney(d.disputedAmountCents, d.currency)));

      const tdSt = document.createElement('td');
      tdSt.appendChild(makeBadge(d.status, statusKind(d.status)));
      tr.appendChild(tdSt);

      const pathLabel =
        d.ce3Result && d.ce3Result.qualified
          ? 'CE 3.0'
          : d.threeDsShift && d.threeDsShift.liabilityShift
            ? '3DS2'
            : 'STD';
      tr.appendChild(makeEl('td', '', pathLabel));

      const tdAct = document.createElement('td');
      const wrap = makeEl('div', 'btn-row');

      const submitBtn = makeEl('button', 'btn', d.status === 'PENDING_APPROVAL' ? 'Approve' : 'Submit');
      submitBtn.type = 'button';
      submitBtn.addEventListener('click', async () => {
        try {
          const out = await apiFetch(`/api/disputes/${encodeURIComponent(d.id)}/submit`, {
            method: 'POST',
            body: {},
          });
          $('disputeActionResult').textContent = JSON.stringify(out, null, 2);
          await refreshAll();
        } catch (err) {
          $('disputeActionResult').textContent = `Error: ${err.message}`;
        }
      });
      wrap.appendChild(submitBtn);

      const packBtn = makeEl('button', 'btn btn-secondary', 'A4 Pack');
      packBtn.type = 'button';
      packBtn.addEventListener('click', async () => {
        try {
          const html = await apiFetch(`/api/exports/disputes/${encodeURIComponent(d.id)}/evidence-pack.html`, {
            headers: { Accept: 'text/html' },
          });
          const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
          window.open(URL.createObjectURL(blob), '_blank', 'noopener');
        } catch (err) {
          setStatus(`Failed to open A4 pack: ${err.message}`);
        }
      });
      wrap.appendChild(packBtn);

      tdAct.appendChild(wrap);
      tr.appendChild(tdAct);
      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  function renderCe3Matches(matches) {
    const tbody = $('ce3MatchesBody');
    const rows = (matches || []).map((m) => {
      const tr = document.createElement('tr');
      tr.appendChild(makeEl('td', '', m.id));
      tr.appendChild(makeEl('td', '', m.merchantId));
      tr.appendChild(makeEl('td', '', m.certId));
      tr.appendChild(makeEl('td', '', (m.qualifyingTxIds || []).join(', ')));
      tr.appendChild(makeEl('td', '', (m.sharedElements || []).join(', ')));
      tr.appendChild(makeEl('td', '', m.evaluatedAt));
      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  function renderVampTable(mids) {
    const tbody = $('vampTableBody');
    const rows = (mids || []).map((m) => {
      const v = m.vamp;
      const tr = document.createElement('tr');
      tr.appendChild(makeEl('td', '', m.merchantId));
      tr.appendChild(makeEl('td', '', m.dbaName));
      tr.appendChild(makeEl('td', '', v.visa.settledCount));
      tr.appendChild(makeEl('td', '', `${v.visa.grossVampRatioBps} bps`));
      tr.appendChild(makeEl('td', '', `${v.visa.netVampRatioBps} bps`));
      tr.appendChild(makeEl('td', '', `${v.visa.savedVampBps} bps`));
      const tdZ = document.createElement('td');
      tdZ.appendChild(makeBadge(v.visa.zone, statusKind(v.visa.zone)));
      tr.appendChild(tdZ);
      tr.appendChild(makeEl('td', '', `${v.mastercard.netEcmRatioBps} bps (${v.mastercard.zone})`));
      tr.appendChild(makeEl('td', '', m.frozen ? 'FROZEN' : 'ACTIVE'));
      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  function renderVault(artifacts) {
    const tbody = $('vaultTableBody');
    const rows = (artifacts || []).map((a) => {
      const tr = document.createElement('tr');
      tr.appendChild(makeEl('td', '', a.id));
      tr.appendChild(makeEl('td', '', a.title));
      tr.appendChild(makeEl('td', '', a.category));
      tr.appendChild(makeEl('td', '', a.kekId));
      tr.appendChild(makeEl('td', '', a.pciPanScrubbed ? 'YES' : 'NO'));
      tr.appendChild(makeEl('td', '', a.legalHold ? 'HOLD' : 'NONE'));
      tr.appendChild(makeEl('td', '', a.shredded ? 'SHREDDED' : 'SEALED'));

      const tdAct = document.createElement('td');
      const decBtn = makeEl('button', 'btn btn-secondary', 'Decrypt');
      decBtn.type = 'button';
      decBtn.addEventListener('click', async () => {
        try {
          const out = await apiFetch(`/api/vault/artifacts/${encodeURIComponent(a.id)}/decrypt`, {
            method: 'POST',
            body: { reason: 'Studio evidence pack review' },
          });
          $('vaultOutputBox').textContent = JSON.stringify(out, null, 2);
        } catch (err) {
          $('vaultOutputBox').textContent = `Error: ${err.message}`;
        }
      });
      tdAct.appendChild(decBtn);
      tr.appendChild(tdAct);
      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  function renderWaivers(waivers) {
    const tbody = $('waiversTableBody');
    const rows = (waivers || []).map((w) => {
      const tr = document.createElement('tr');
      tr.appendChild(makeEl('td', '', w.id));
      tr.appendChild(makeEl('td', '', w.merchantId));
      tr.appendChild(makeEl('td', '', w.waiverType));
      const tdS = document.createElement('td');
      tdS.appendChild(makeBadge(w.status, statusKind(w.status)));
      tr.appendChild(tdS);
      tr.appendChild(makeEl('td', '', w.requestedBy));
      const tdA = document.createElement('td');
      if (w.status === 'PENDING_APPROVAL') {
        const btn = makeEl('button', 'btn', 'Approve');
        btn.type = 'button';
        btn.addEventListener('click', async () => {
          try {
            const out = await apiFetch(`/api/waivers/${encodeURIComponent(w.id)}/approve`, {
              method: 'POST',
              body: { approvalNotes: 'Approved via Command Studio' },
            });
            $('governanceOutputBox').textContent = JSON.stringify(out, null, 2);
            await refreshAll();
          } catch (err) {
            $('governanceOutputBox').textContent = `Error: ${err.message}`;
          }
        });
        tdA.appendChild(btn);
      } else {
        tdA.textContent = w.certId || '-';
      }
      tr.appendChild(tdA);
      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  function renderWebhooks(webhooks) {
    const tbody = $('webhooksTableBody');
    const rows = (webhooks || []).map((w) => {
      const tr = document.createElement('tr');
      tr.appendChild(makeEl('td', '', w.id));
      tr.appendChild(makeEl('td', '', w.url));
      tr.appendChild(makeEl('td', '', (w.events || []).join(', ')));
      tr.appendChild(makeEl('td', '', w.active ? 'YES' : 'NO'));
      tr.appendChild(makeEl('td', '', w.hasPreviousSecret ? 'DUAL-KEY' : 'PRIMARY'));
      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  function renderAudit(entries) {
    const tbody = $('auditTableBody');
    const rows = (entries || []).slice(0, 20).map((e) => {
      const tr = document.createElement('tr');
      tr.appendChild(makeEl('td', '', e.seq));
      tr.appendChild(makeEl('td', '', e.action));
      tr.appendChild(makeEl('td', '', e.actor));
      tr.appendChild(makeEl('td', '', `${e.resourceType}:${e.resourceId}`));
      tr.appendChild(makeEl('td', '', e.ts));
      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  async function refreshAll() {
    if (!state.apiKey) return;
    try {
      const overview = await apiFetch('/api/overview');
      $('actorBadge').textContent = `${overview.actor.name} (${overview.actor.role})`;
      renderKpis(overview);
      renderOverviewVamp(overview.vampMetrics);

      const [disputesRes, midsRes, ce3Res, waiversRes, auditRes] = await Promise.all([
        apiFetch('/api/disputes'),
        apiFetch('/api/mids'),
        apiFetch('/api/ce3/matches'),
        apiFetch('/api/waivers'),
        apiFetch('/api/audit'),
      ]);
      renderDisputes(disputesRes.disputes);
      renderVampTable(midsRes.mids);
      renderCe3Matches(ce3Res.matches);
      renderWaivers(waiversRes.waivers);
      renderAudit(auditRes.entries);

      try {
        const vaultRes = await apiFetch('/api/vault/artifacts');
        renderVault(vaultRes.artifacts);
      } catch {
        // observer/acquirer roles do not access vault
      }

      try {
        const whRes = await apiFetch('/api/webhooks');
        renderWebhooks(whRes.webhooks);
      } catch {
        // non-admin roles may not access webhooks
      }

      setStatus(`Connected to ${overview.workspaceName} — Audit Chain ${overview.auditChain.valid ? 'VERIFIED' : 'BROKEN'}.`);
    } catch (err) {
      setStatus(`Error: ${err.message}`);
    }
  }

  async function downloadWithAuth(urlPath, fileName, mimeType) {
    try {
      const data = await apiFetch(urlPath, { headers: { Accept: mimeType } });
      const blob = new Blob([data], { type: mimeType });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = fileName;
      a.click();
    } catch (err) {
      setStatus(`Export failed: ${err.message}`);
    }
  }

  function wireNavigation() {
    const buttons = document.querySelectorAll('.nav-btn');
    buttons.forEach((btn) => {
      btn.addEventListener('click', () => {
        buttons.forEach((b) => b.classList.remove('active'));
        btn.classList.add('active');
        const target = btn.getAttribute('data-view');
        document.querySelectorAll('.view').forEach((v) => v.classList.remove('active'));
        const panel = $(`view-${target}`);
        if (panel) panel.classList.add('active');
      });
    });
  }

  function wireForms() {
    $('connectBtn').addEventListener('click', async () => {
      state.apiKey = $('apiKeyInput').value.trim();
      await refreshAll();
    });
    $('refreshBtn').addEventListener('click', refreshAll);

    $('runSweepBtn').addEventListener('click', async () => {
      try {
        const out = await apiFetch('/api/radar/sweep', { method: 'POST', body: { force: true } });
        $('sseFeedBox').textContent = JSON.stringify(out, null, 2);
        await refreshAll();
      } catch (err) {
        $('sseFeedBox').textContent = `Error: ${err.message}`;
      }
    });

    $('evalGateBtn').addEventListener('click', async () => {
      try {
        const out = await apiFetch('/api/gate/evaluate', { method: 'POST', body: {} });
        $('sseFeedBox').textContent = JSON.stringify(out, null, 2);
      } catch (err) {
        $('sseFeedBox').textContent = `Error: ${err.message}`;
      }
    });

    $('ingestDisputeForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const fd = new FormData(ev.target);
      try {
        const out = await apiFetch('/api/disputes', {
          method: 'POST',
          body: {
            externalDisputeId: fd.get('externalDisputeId'),
            merchantId: fd.get('merchantId'),
            network: fd.get('network'),
            reasonCode: fd.get('reasonCode'),
            disputedAmountCents: Number(fd.get('disputedAmountCents')),
            cardFingerprint: fd.get('cardFingerprint'),
            footprints: {
              accountId: fd.get('accountId'),
              ipAddress: fd.get('ipAddress'),
              deviceId: fd.get('deviceId'),
            },
          },
        });
        $('disputeActionResult').textContent = JSON.stringify(out, null, 2);
        await refreshAll();
      } catch (err) {
        $('disputeActionResult').textContent = `Error: ${err.message}`;
      }
    });

    $('histTxForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const fd = new FormData(ev.target);
      try {
        const out = await apiFetch('/api/transactions/history', {
          method: 'POST',
          body: {
            externalTxId: fd.get('externalTxId'),
            merchantId: fd.get('merchantId'),
            cardFingerprint: fd.get('cardFingerprint'),
            amountCents: Number(fd.get('amountCents')),
            settledAt: fd.get('settledAt'),
            accountId: fd.get('accountId'),
            ipAddress: fd.get('ipAddress'),
            deviceId: fd.get('deviceId'),
          },
        });
        $('ce3OutputBox').textContent = JSON.stringify(out, null, 2);
      } catch (err) {
        $('ce3OutputBox').textContent = `Error: ${err.message}`;
      }
    });

    $('ce3EvalForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const fd = new FormData(ev.target);
      try {
        const out = await apiFetch('/api/ce3/evaluate', {
          method: 'POST',
          body: {
            merchantId: fd.get('merchantId'),
            network: 'VISA',
            reasonCode: '10.4',
            cardFingerprint: fd.get('cardFingerprint'),
            accountId: fd.get('accountId'),
            ipAddress: fd.get('ipAddress'),
            deviceId: fd.get('deviceId'),
            issueCertificate: true,
          },
        });
        $('ce3OutputBox').textContent = JSON.stringify(out, null, 2);
        await refreshAll();
      } catch (err) {
        $('ce3OutputBox').textContent = `Error: ${err.message}`;
      }
    });

    $('rdrAlertForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const fd = new FormData(ev.target);
      try {
        const out = await apiFetch('/api/pre-dispute-alerts', {
          method: 'POST',
          body: {
            externalAlertId: fd.get('externalAlertId'),
            merchantId: fd.get('merchantId'),
            provider: fd.get('provider'),
            network: fd.get('network'),
            amountCents: Number(fd.get('amountCents')),
          },
        });
        $('rdrOutputBox').textContent = JSON.stringify(out, null, 2);
        await refreshAll();
      } catch (err) {
        $('rdrOutputBox').textContent = `Error: ${err.message}`;
      }
    });

    $('freezeForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const fd = new FormData(ev.target);
      try {
        const out = await apiFetch('/api/freeze', {
          method: 'POST',
          body: {
            scope: fd.get('scope'),
            merchantId: fd.get('scope') === 'MID' ? fd.get('merchantId') : null,
            frozen: fd.get('frozen') === 'true',
            reason: fd.get('reason'),
          },
        });
        $('rdrOutputBox').textContent = JSON.stringify(out, null, 2);
        await refreshAll();
      } catch (err) {
        $('rdrOutputBox').textContent = `Error: ${err.message}`;
      }
    });

    $('vaultStoreForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const fd = new FormData(ev.target);
      try {
        const out = await apiFetch('/api/vault/artifacts', {
          method: 'POST',
          body: {
            title: fd.get('title'),
            category: fd.get('category'),
            disputeId: fd.get('disputeId'),
            merchantId: fd.get('merchantId'),
            legalHold: fd.get('legalHold') === 'true',
            plaintext: fd.get('plaintext'),
          },
        });
        $('vaultOutputBox').textContent = JSON.stringify(out, null, 2);
        await refreshAll();
      } catch (err) {
        $('vaultOutputBox').textContent = `Error: ${err.message}`;
      }
    });

    $('rotateKekBtn').addEventListener('click', async () => {
      try {
        const out = await apiFetch('/api/vault/rotate-kek', { method: 'POST', body: {} });
        $('vaultOutputBox').textContent = JSON.stringify(out, null, 2);
        await refreshAll();
      } catch (err) {
        $('vaultOutputBox').textContent = `Error: ${err.message}`;
      }
    });

    $('waiverForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const fd = new FormData(ev.target);
      try {
        const out = await apiFetch('/api/waivers', {
          method: 'POST',
          body: {
            merchantId: fd.get('merchantId'),
            waiverType: fd.get('waiverType'),
            reason: fd.get('reason'),
          },
        });
        $('governanceOutputBox').textContent = JSON.stringify(out, null, 2);
        await refreshAll();
      } catch (err) {
        $('governanceOutputBox').textContent = `Error: ${err.message}`;
      }
    });

    $('portalInviteForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const fd = new FormData(ev.target);
      try {
        const out = await apiFetch('/api/portal/invites', {
          method: 'POST',
          body: {
            merchantId: fd.get('merchantId'),
            acquirerName: fd.get('acquirerName'),
            pin: fd.get('pin'),
          },
        });
        $('governanceOutputBox').textContent = JSON.stringify(out, null, 2);
      } catch (err) {
        $('governanceOutputBox').textContent = `Error: ${err.message}`;
      }
    });

    $('rotateJwksBtn').addEventListener('click', async () => {
      try {
        const out = await apiFetch('/api/jwks/rotate', { method: 'POST', body: {} });
        $('governanceOutputBox').textContent = JSON.stringify(out, null, 2);
      } catch (err) {
        $('governanceOutputBox').textContent = `Error: ${err.message}`;
      }
    });

    $('webhookForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const fd = new FormData(ev.target);
      try {
        const out = await apiFetch('/api/webhooks', {
          method: 'POST',
          body: { url: fd.get('url'), description: fd.get('description') },
        });
        $('governanceOutputBox').textContent = JSON.stringify(out, null, 2);
        await refreshAll();
      } catch (err) {
        $('governanceOutputBox').textContent = `Error: ${err.message}`;
      }
    });

    $('exportDisputesCsvBtn').addEventListener('click', () =>
      downloadWithAuth('/api/exports/disputes.csv', 'chargebackforge-disputes.csv', 'text/csv;charset=utf-8')
    );
    $('exportVampCsvBtn').addEventListener('click', () =>
      downloadWithAuth('/api/exports/vamp-report.csv', 'chargebackforge-vamp-report.csv', 'text/csv;charset=utf-8')
    );
    $('exportCe3CsvBtn').addEventListener('click', () =>
      downloadWithAuth('/api/exports/ce3-matches.csv', 'chargebackforge-ce3-matches.csv', 'text/csv;charset=utf-8')
    );
    $('exportAuditPackBtn').addEventListener('click', async () => {
      try {
        const html = await apiFetch('/api/exports/audit-pack.html', { headers: { Accept: 'text/html' } });
        const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
        window.open(URL.createObjectURL(blob), '_blank', 'noopener');
      } catch (err) {
        setStatus(`Export failed: ${err.message}`);
      }
    });
    $('verifyAuditBtn').addEventListener('click', async () => {
      try {
        const out = await apiFetch('/api/audit/verify');
        $('auditOutputBox').textContent = JSON.stringify(out, null, 2);
      } catch (err) {
        $('auditOutputBox').textContent = `Error: ${err.message}`;
      }
    });

    $('apiKeyForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const fd = new FormData(ev.target);
      try {
        const out = await apiFetch('/api/api-keys', {
          method: 'POST',
          body: {
            name: fd.get('name'),
            role: fd.get('role'),
            merchantScopes: [String(fd.get('merchantScope') || '*').trim()],
          },
        });
        $('apiKeyOutputBox').textContent = JSON.stringify(out, null, 2);
      } catch (err) {
        $('apiKeyOutputBox').textContent = `Error: ${err.message}`;
      }
    });
  }

  wireNavigation();
  wireForms();
})();
