'use strict';

(function initMiCAForgePortal() {
  let portalToken = '';

  const toastEl = document.getElementById('toast');
  const sessionBadge = document.getElementById('portal-session-badge');
  const workspaceSection = document.getElementById('portal-workspace-section');
  const refreshBtn = document.getElementById('btn-portal-refresh');
  const logoutBtn = document.getElementById('btn-portal-logout');

  function showToast(msg) {
    toastEl.textContent = String(msg);
    toastEl.classList.add('show');
    setTimeout(() => toastEl.classList.remove('show'), 3500);
  }

  function clearEl(el) {
    el.replaceChildren();
  }

  function td(text, className) {
    const cell = document.createElement('td');
    if (className) cell.className = className;
    cell.textContent = text === null || text === undefined ? '' : String(text);
    return cell;
  }

  function badge(text, kind) {
    const span = document.createElement('span');
    span.className = kind ? `badge badge-${kind}` : 'badge';
    span.textContent = String(text);
    return span;
  }

  function formatEur(centsStr) {
    try {
      const eur = BigInt(centsStr || '0') / 100n;
      return `EUR ${eur.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',')}`;
    } catch {
      return 'EUR 0';
    }
  }

  function formatBps(bps) {
    const n = Number(bps || 0);
    return `${(n / 100).toFixed(2)}%`;
  }

  async function portalApi(method, url, body) {
    const headers = {};
    if (portalToken) headers.Authorization = `Bearer ${portalToken}`;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(url, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error((data && data.error) || `HTTP ${res.status}`);
    }
    return data;
  }

  function renderEmptyRow(tbody, colspan, message) {
    const tr = document.createElement('tr');
    const cell = document.createElement('td');
    cell.colSpan = colspan;
    cell.className = 'empty-state';
    cell.textContent = message;
    tr.appendChild(cell);
    tbody.appendChild(tr);
  }

  function renderWorkspace(ws) {
    workspaceSection.classList.remove('hidden');
    refreshBtn.classList.remove('hidden');
    logoutBtn.classList.remove('hidden');

    sessionBadge.textContent = `${ws.portalRole} · ${ws.recipientName}`;
    sessionBadge.className = 'badge badge-pass';

    document.getElementById('portal-role-heading').textContent =
      `${ws.casp.legalName} (${ws.casp.memberState} · ${ws.casp.ncaName})`;

    const kpiGrid = document.getElementById('portal-casp-kpis');
    clearEl(kpiGrid);
    const kpis = [
      ['MiCA Gate Decision', ws.gate.decision, ws.casp.authorizationNumber],
      ['Authorization Status', ws.casp.authorizationStatus, ws.casp.prudentialClass],
      ['ISO 17442 LEI', ws.casp.lei, ws.casp.prudentialCompliant ? 'Art. 67 Own-Funds PASS' : 'Own-Funds Shortfall'],
      ['Scoped Records', `${ws.reserves.length} Res · ${ws.whitepapers.length} WP · ${ws.transfers.length} TFR`, ws.portalRole],
    ];
    for (const [label, value, sub] of kpis) {
      const card = document.createElement('div');
      card.className = 'kpi-card';
      const l = document.createElement('div');
      l.className = 'kpi-label';
      l.textContent = label;
      const v = document.createElement('div');
      v.className = 'kpi-value';
      v.textContent = value;
      const s = document.createElement('div');
      s.className = 'kpi-sub';
      s.textContent = sub;
      card.appendChild(l);
      card.appendChild(v);
      card.appendChild(s);
      kpiGrid.appendChild(card);
    }

    const blockersEl = document.getElementById('portal-gate-blockers');
    if (ws.gate.blockers && ws.gate.blockers.length > 0) {
      blockersEl.textContent = `Active Gate Blockers: ${ws.gate.blockers.join(' | ')}`;
    } else {
      blockersEl.textContent = 'No active MiCA / EU TFR supervisory gate blockers.';
    }

    const resTbody = document.getElementById('portal-reserves-tbody');
    clearEl(resTbody);
    if (!ws.reserves || ws.reserves.length === 0) {
      renderEmptyRow(resTbody, 6, 'No EMT/ART reserve ledgers scoped to this CASP.');
    } else {
      for (const r of ws.reserves) {
        const tr = document.createElement('tr');
        tr.appendChild(td(`${r.tokenSymbol} (${r.tokenName})`));
        tr.appendChild(td(`${r.tokenType} / ${r.referenceCurrency}`));
        tr.appendChild(td(r.dti, 'mono'));
        tr.appendChild(td(formatEur(r.circulatingSupplyEurCents)));
        tr.appendChild(td(`${formatBps(r.backingRatioBps)} back · ${formatBps(r.cashRatioBps)} cash`));
        const stCell = document.createElement('td');
        stCell.appendChild(
          badge(r.attestationStatus, r.attestationStatus === 'ATTESTED' && r.compliant ? 'pass' : 'warn')
        );
        tr.appendChild(stCell);
        resTbody.appendChild(tr);
      }
    }

    const wpTbody = document.getElementById('portal-whitepapers-tbody');
    clearEl(wpTbody);
    if (!ws.whitepapers || ws.whitepapers.length === 0) {
      renderEmptyRow(wpTbody, 6, 'No ESMA MiCA whitepapers scoped to this CASP.');
    } else {
      for (const w of ws.whitepapers) {
        const tr = document.createElement('tr');
        tr.appendChild(td(w.tokenSymbol));
        tr.appendChild(td(w.title));
        tr.appendChild(td(w.category));
        tr.appendChild(td(w.dti, 'mono'));
        tr.appendChild(td(`${w.completenessPct}%`));
        const stCell = document.createElement('td');
        stCell.appendChild(badge(w.status, w.status === 'APPROVED' ? 'pass' : 'warn'));
        tr.appendChild(stCell);
        wpTbody.appendChild(tr);
      }
    }

    const txTbody = document.getElementById('portal-transfers-tbody');
    clearEl(txTbody);
    if (!ws.transfers || ws.transfers.length === 0) {
      renderEmptyRow(txTbody, 6, 'No TFR IVMS-101 transfers visible for this portal role.');
    } else {
      for (const t of ws.transfers) {
        const tr = document.createElement('tr');
        tr.appendChild(td(t.id, 'mono'));
        tr.appendChild(td(t.assetSymbol));
        tr.appendChild(td(t.direction));
        tr.appendChild(td(t.counterpartyType));
        tr.appendChild(td(formatEur(t.amountEurCents)));
        const stCell = document.createElement('td');
        stCell.appendChild(badge(t.decision, t.decision === 'RELEASE' ? 'pass' : 'blocked'));
        tr.appendChild(stCell);
        txTbody.appendChild(tr);
      }
    }

    document.getElementById('portal-workspace-json').textContent = JSON.stringify(ws, null, 2);
  }

  async function loadWorkspace() {
    const ws = await portalApi('GET', '/api/portal/workspace');
    renderWorkspace(ws);
  }

  document.getElementById('portal-auth-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const res = await portalApi('POST', '/api/portal/login', {
        inviteId: document.getElementById('portal-invite-id').value.trim(),
        pin: document.getElementById('portal-pin').value,
      });
      portalToken = res.token;
      showToast(`Authenticated as ${res.portalRole} (${res.recipientName})`);
      await loadWorkspace();
    } catch (err) {
      showToast(err.message);
    }
  });

  refreshBtn.addEventListener('click', async () => {
    try {
      await loadWorkspace();
      showToast('Scoped workspace refreshed');
    } catch (err) {
      showToast(err.message);
    }
  });

  logoutBtn.addEventListener('click', () => {
    portalToken = '';
    workspaceSection.classList.add('hidden');
    refreshBtn.classList.add('hidden');
    logoutBtn.classList.add('hidden');
    sessionBadge.textContent = 'Unauthenticated';
    sessionBadge.className = 'badge';
    showToast('Portal session cleared');
  });
})();
