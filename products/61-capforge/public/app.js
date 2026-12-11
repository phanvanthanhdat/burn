'use strict';

(function () {
  let apiKey = '';
  let workspaceFrozen = false;

  const $ = (id) => document.getElementById(id);

  function setStatus(msg) {
    const el = $('statusBanner');
    if (el) el.textContent = msg;
  }

  function formatUsd(cents) {
    const val = Number(cents || 0) / 100;
    return `$${val.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
  }

  function formatBps(bps) {
    return `${(Number(bps || 0) / 100).toFixed(2)}%`;
  }

  function clearNode(node) {
    while (node && node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function appendCell(tr, text) {
    const td = document.createElement('td');
    td.textContent = String(text ?? '');
    tr.appendChild(td);
    return td;
  }

  async function api(method, route, body = null) {
    const headers = {};
    if (apiKey) headers.Authorization = `Bearer ${apiKey}`;
    if (body !== null) headers['Content-Type'] = 'application/json';
    const res = await fetch(route, {
      method,
      headers,
      body: body !== null ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let data = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch (_) {
      data = { raw: text };
    }
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return data;
  }

  async function downloadWithAuth(route, filename) {
    const headers = apiKey ? { Authorization: `Bearer ${apiKey}` } : {};
    const res = await fetch(route, { headers });
    if (!res.ok) throw new Error(`Export failed (${res.status})`);
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  function renderKpis(summary) {
    const grid = $('overviewKpis');
    clearNode(grid);
    const cap = summary.capTable;
    const fmv = cap.active409a && cap.active409a.valuation
      ? formatUsd(cap.active409a.valuation.fmvPerShareCents)
      : 'None';
    const items = [
      ['Fully Diluted Shares', cap.totalFullyDilutedShares.toLocaleString('en-US')],
      ['Capital Invested', formatUsd(cap.totalCapitalInvestedCents)],
      ['Convertibles Principal', formatUsd(cap.totalConvertiblePrincipalCents)],
      ['Active 409A FMV', fmv],
      ['Option Pool Available', cap.optionPool.availableShares.toLocaleString('en-US')],
      ['Health Score / Gate', `${summary.healthScore}/100 (${summary.gate.verdict})`],
    ];
    for (const [label, val] of items) {
      const box = document.createElement('div');
      box.className = 'kpi';
      const lEl = document.createElement('div');
      lEl.className = 'kpi-label';
      lEl.textContent = label;
      const vEl = document.createElement('div');
      vEl.className = 'kpi-val';
      vEl.textContent = val;
      box.appendChild(lEl);
      box.appendChild(vEl);
      grid.appendChild(box);
    }
  }

  function renderCapTable(cap) {
    const tbody = $('capTableBody');
    clearNode(tbody);
    for (const r of cap.stakeholderRows) {
      const tr = document.createElement('tr');
      appendCell(tr, r.name);
      appendCell(tr, r.stakeholderType);
      appendCell(tr, r.commonShares.toLocaleString('en-US'));
      appendCell(tr, r.preferredShares.toLocaleString('en-US'));
      appendCell(tr, r.optionsGrantedActive.toLocaleString('en-US'));
      appendCell(tr, r.totalFullyDilutedShares.toLocaleString('en-US'));
      appendCell(tr, formatBps(r.ownershipBps));
      tbody.appendChild(tr);
    }

    const cBody = $('classTableBody');
    clearNode(cBody);
    for (const c of cap.shareClasses) {
      const tr = document.createElement('tr');
      appendCell(tr, `${c.name} (${c.symbol})`);
      appendCell(tr, c.type.toUpperCase());
      appendCell(tr, c.authorizedShares.toLocaleString('en-US'));
      appendCell(tr, c.issuedShares.toLocaleString('en-US'));
      appendCell(tr, formatUsd(c.originalIssuePriceCents));
      appendCell(tr, c.type === 'preferred'
        ? `${(c.liquidationMultipleBps / 10000).toFixed(2)}x ${c.participating ? 'Participating' : 'Non-Participating'} (Rank ${c.seniorityRank})`
        : 'Common');
      cBody.appendChild(tr);
    }
  }

  async function refreshAll() {
    if (!apiKey) return;
    try {
      const summary = await api('GET', '/api/summary');
      workspaceFrozen = Boolean(summary.workspaceFreeze && summary.workspaceFreeze.frozen);
      renderKpis(summary);
      renderCapTable(summary.capTable);

      const opts = await api('GET', '/api/options');
      const optBody = $('optionGrantsBody');
      clearNode(optBody);
      for (const g of opts.grants) {
        const tr = document.createElement('tr');
        appendCell(tr, g.grantNumber);
        appendCell(tr, g.stakeholderId);
        appendCell(tr, g.grantType.toUpperCase());
        appendCell(tr, g.totalShares.toLocaleString('en-US'));
        appendCell(tr, formatUsd(g.strikePriceCents));
        appendCell(tr, g.vestingStatus.vestedShares.toLocaleString('en-US'));
        appendCell(tr, g.vestingStatus.exercisableShares.toLocaleString('en-US'));
        appendCell(tr, g.status);
        optBody.appendChild(tr);
      }

      const consents = await api('GET', '/api/board-consents');
      const bcBody = $('consentsBody');
      clearNode(bcBody);
      for (const bc of consents.boardConsents) {
        const tr = document.createElement('tr');
        appendCell(tr, bc.consentNumber);
        appendCell(tr, bc.title);
        appendCell(tr, bc.quorumRule);
        appendCell(tr, `${bc.votes.length}/${bc.requiredApprovals}`);
        appendCell(tr, bc.status.toUpperCase());
        appendCell(tr, bc.certificate ? bc.certificate.certId : '—');
        bcBody.appendChild(tr);
      }

      const vals = await api('GET', '/api/valuations-409a');
      $('val409aOutput').textContent = JSON.stringify(vals, null, 2);

      const vault = await api('GET', '/api/vault');
      $('vaultOutput').textContent = JSON.stringify(vault, null, 2);

      const portals = await api('GET', '/api/portals');
      $('portalOutput').textContent = JSON.stringify(portals, null, 2);

      const radar = await api('GET', '/api/radar/alerts');
      $('radarOutput').textContent = JSON.stringify(radar, null, 2);

      const webhooks = await api('GET', '/api/webhooks');
      $('webhookOutput').textContent = JSON.stringify(webhooks, null, 2);

      setStatus(`Connected as ${summary.actor.role} (${summary.actor.actorId}) — ${summary.capTable.companyName} | Gate: ${summary.gate.verdict}`);
    } catch (err) {
      setStatus(`Error: ${err.message}`);
    }
  }

  // Navigation switching
  for (const btn of document.querySelectorAll('.nav-btn')) {
    btn.addEventListener('click', () => {
      for (const b of document.querySelectorAll('.nav-btn')) b.classList.remove('active');
      for (const s of document.querySelectorAll('.view-section')) s.classList.remove('active');
      btn.classList.add('active');
      const target = $(btn.dataset.view);
      if (target) target.classList.add('active');
    });
  }

  $('connectBtn').addEventListener('click', () => {
    apiKey = $('apiKeyInput').value.trim();
    refreshAll();
  });

  $('refreshBtn').addEventListener('click', () => refreshAll());

  $('exportCapCsvBtn').addEventListener('click', () => downloadWithAuth('/api/exports/cap-table.csv', 'capforge-cap-table.csv').catch((e) => setStatus(e.message)));
  $('exportVestingCsvBtn').addEventListener('click', () => downloadWithAuth('/api/exports/vesting-ledger.csv', 'capforge-vesting-ledger.csv').catch((e) => setStatus(e.message)));
  $('exportConvCsvBtn').addEventListener('click', () => downloadWithAuth('/api/exports/convertibles.csv', 'capforge-convertibles.csv').catch((e) => setStatus(e.message)));
  $('exportAuditCsvBtn').addEventListener('click', () => downloadWithAuth('/api/exports/audit-log.csv', 'capforge-audit-log.csv').catch((e) => setStatus(e.message)));
  $('exportPackHtmlBtn').addEventListener('click', async () => {
    try {
      const headers = apiKey ? { Authorization: `Bearer ${apiKey}` } : {};
      const res = await fetch('/api/exports/due-diligence-pack.html', { headers });
      const html = await res.text();
      const blob = new Blob([html], { type: 'text/html' });
      window.open(URL.createObjectURL(blob), '_blank', 'noopener');
    } catch (e) {
      setStatus(e.message);
    }
  });

  $('shareClassForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('POST', '/api/share-classes', {
        name: $('clsName').value,
        symbol: $('clsSymbol').value,
        type: $('clsType').value,
        authorizedShares: Number($('clsAuthorized').value),
        originalIssuePriceCents: Number($('clsPriceCents').value),
        seniorityRank: Number($('clsSeniority').value || 1),
      });
      await refreshAll();
    } catch (err) { setStatus(`Error: ${err.message}`); }
  });

  $('stakeholderForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const out = await api('POST', '/api/stakeholders', {
        name: $('shName').value,
        email: $('shEmail').value,
        stakeholderType: $('shType').value,
        title: $('shTitle').value,
      });
      setStatus(`Registered stakeholder ${out.stakeholder.id}`);
      await refreshAll();
    } catch (err) { setStatus(`Error: ${err.message}`); }
  });

  $('issueStockForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const out = await api('POST', '/api/holdings', {
        stakeholderId: $('issStakeholderId').value,
        shareClassId: $('issClassId').value,
        shares: Number($('issShares').value),
        pricePerShareCents: Number($('issPriceCents').value),
      });
      setStatus(`Issued certificate ${out.holding.certificateNumber}`);
      await refreshAll();
    } catch (err) { setStatus(`Error: ${err.message}`); }
  });

  $('val409aForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const out = await api('POST', '/api/valuations-409a', {
        provider: $('v409Provider').value,
        fmvPerShareCents: Number($('v409FmvCents').value),
        enterpriseValueCents: Number($('v409EvCents').value),
        methodology: $('v409Method').value,
      });
      $('val409aOutput').textContent = JSON.stringify(out, null, 2);
      await refreshAll();
    } catch (err) { setStatus(`Error: ${err.message}`); }
  });

  $('grantOptionForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const out = await api('POST', '/api/options', {
        stakeholderId: $('optStakeholderId').value,
        grantType: $('optType').value,
        totalShares: Number($('optShares').value),
        strikePriceCents: Number($('optStrikeCents').value),
        cliffMonths: Number($('optCliff').value),
        totalMonths: Number($('optTotalMonths').value),
      });
      setStatus(`Granted ${out.grant.grantNumber} (${out.grant.totalShares} shares)`);
      await refreshAll();
    } catch (err) { setStatus(`Error: ${err.message}`); }
  });

  $('convertibleForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const out = await api('POST', '/api/convertibles', {
        name: $('convName').value,
        stakeholderId: $('convStakeholderId').value,
        instrumentType: $('convType').value,
        principalCents: Number($('convPrincipalCents').value),
        valuationCapCents: Number($('convCapCents').value) || null,
        discountBps: Number($('convDiscountBps').value || 0),
      });
      setStatus(`Registered convertible ${out.convertible.id}`);
      await refreshAll();
    } catch (err) { setStatus(`Error: ${err.message}`); }
  });

  $('dilutionForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const out = await api('POST', '/api/modeling/dilution', {
        roundName: $('dilRoundName').value,
        preMoneyValuationCents: Number($('dilPreMoney').value),
        newMoneyCents: Number($('dilNewMoney').value),
        targetPostMoneyOptionPoolBps: Number($('dilPoolBps').value),
      });
      $('dilutionOutput').textContent = JSON.stringify(out.model, null, 2);
    } catch (err) { setStatus(`Error: ${err.message}`); }
  });

  $('waterfallForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const out = await api('POST', '/api/modeling/waterfall', {
        exitProceedsCents: Number($('wflProceeds').value),
        carveOutCents: Number($('wflCarveOut').value || 0),
      });
      $('waterfallOutput').textContent = JSON.stringify(out.waterfall, null, 2);
    } catch (err) { setStatus(`Error: ${err.message}`); }
  });

  $('consentForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const directors = $('bcDirectors').value.split(',').map((s) => s.trim()).filter(Boolean);
      const out = await api('POST', '/api/board-consents', {
        title: $('bcTitle').value,
        category: $('bcCategory').value,
        directors,
        quorumRule: $('bcQuorum').value,
      });
      setStatus(`Proposed Board Consent ${out.boardConsent.consentNumber}`);
      await refreshAll();
    } catch (err) { setStatus(`Error: ${err.message}`); }
  });

  $('evalGateBtn').addEventListener('click', async () => {
    try {
      const out = await api('POST', '/api/gate/evaluate', {});
      $('gateOutput').textContent = JSON.stringify(out, null, 2);
    } catch (err) { setStatus(`Error: ${err.message}`); }
  });

  $('freezeWsBtn').addEventListener('click', async () => {
    try {
      const out = await api('POST', '/api/freeze/workspace', {
        frozen: !workspaceFrozen,
        reason: !workspaceFrozen ? 'Board closing freeze via Studio' : '',
      });
      $('gateOutput').textContent = JSON.stringify(out, null, 2);
      await refreshAll();
    } catch (err) { setStatus(`Error: ${err.message}`); }
  });

  $('vaultForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const out = await api('POST', '/api/vault', {
        title: $('vltTitle').value,
        docType: $('vltDocType').value,
        stakeholderId: $('vltStakeholderId').value.trim() || null,
        content: $('vltContent').value,
      });
      $('vaultOutput').textContent = JSON.stringify(out, null, 2);
      await refreshAll();
    } catch (err) { setStatus(`Error: ${err.message}`); }
  });

  $('rotateKekBtn').addEventListener('click', async () => {
    try {
      const out = await api('POST', '/api/vault/rotate-key', {});
      $('vaultOutput').textContent = JSON.stringify(out, null, 2);
    } catch (err) { setStatus(`Error: ${err.message}`); }
  });

  $('portalForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const out = await api('POST', '/api/portals', {
        stakeholderId: $('prtStakeholderId').value,
        slug: $('prtSlug').value,
        pin: $('prtPin').value,
      });
      $('portalOutput').textContent = JSON.stringify(out, null, 2);
    } catch (err) { setStatus(`Error: ${err.message}`); }
  });

  $('runRadarBtn').addEventListener('click', async () => {
    try {
      const out = await api('POST', '/api/radar/sweep', {});
      $('radarOutput').textContent = JSON.stringify(out, null, 2);
      await refreshAll();
    } catch (err) { setStatus(`Error: ${err.message}`); }
  });

  $('rotateJwkBtn').addEventListener('click', async () => {
    try {
      const out = await api('POST', '/api/signing-keys/rotate', {});
      $('radarOutput').textContent = JSON.stringify(out, null, 2);
    } catch (err) { setStatus(`Error: ${err.message}`); }
  });

  $('verifyAuditBtn').addEventListener('click', async () => {
    try {
      const out = await api('GET', '/api/audit/verify');
      $('radarOutput').textContent = JSON.stringify(out, null, 2);
    } catch (err) { setStatus(`Error: ${err.message}`); }
  });

  $('webhookForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const out = await api('POST', '/api/webhooks', {
        name: $('whName').value,
        url: $('whUrl').value,
        format: $('whFormat').value,
        events: ['*'],
      });
      $('webhookOutput').textContent = JSON.stringify(out, null, 2);
    } catch (err) { setStatus(`Error: ${err.message}`); }
  });
})();
