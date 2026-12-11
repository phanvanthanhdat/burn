'use strict';

(function () {
  let portalToken = '';

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clearEl(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function fmtUsd(cents) {
    const n = Number(cents || 0) / 100;
    return `$${n.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
  }

  function fmtPct(bps) {
    return `${(Number(bps || 0) / 100).toFixed(2)}%`;
  }

  function showToast(msg, isError) {
    const toast = document.getElementById('toast');
    toast.textContent = msg;
    toast.className = isError ? 'toast visible error' : 'toast visible';
    setTimeout(() => {
      toast.className = 'toast';
    }, 3600);
  }

  async function portalApi(method, path, body) {
    const headers = {};
    if (portalToken) headers['X-Portal-Token'] = portalToken;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(path, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return data;
  }

  function renderView(view) {
    document.getElementById('portalLoginCard').classList.add('hidden');
    document.getElementById('portalContent').classList.remove('hidden');
    document.getElementById('portalFirmBadge').textContent = `${view.session.brokerFirm} (${view.session.importerIds.join(', ')})`;

    const kpiWrap = document.getElementById('portalKpis');
    clearEl(kpiWrap);
    const kpis = [
      ['Readiness Score', `${view.summary.readinessScore} / 100`, 'Scoped importer compliance'],
      ['Approved SKUs', String(view.skus.length), 'GRI-verified HTS codes'],
      ['TFCO1 Origin Certs', String(view.originCertificates.length), 'Ed25519 signed FTA claims'],
      ['Total FTA Savings', fmtUsd(view.summary.totalFtaSavingsCents), 'Duty + USMCA MPF saved'],
    ];
    for (const [label, value, sub] of kpis) {
      const card = el('div', 'kpi-card');
      card.append(el('div', 'kpi-label', label), el('div', 'kpi-value', value), el('div', 'kpi-sub', sub));
      kpiWrap.appendChild(card);
    }

    const impSelect = document.getElementById('queryImporterId');
    clearEl(impSelect);
    for (const imp of view.importers) {
      const opt = el('option', null, `${imp.id} — ${imp.name}`);
      opt.value = imp.id;
      impSelect.appendChild(opt);
    }

    const skuBody = document.getElementById('portalSkusBody');
    clearEl(skuBody);
    for (const s of view.skus) {
      const tr = el('tr');
      tr.append(
        el('td', 'mono', s.skuCode),
        el('td', null, s.productName),
        el('td', 'mono', s.hsCode),
        el('td', null, s.originCountry),
        el('td', null, fmtPct(s.mfnDutyBps)),
        el('td', null, fmtPct(s.usSection301Bps)),
        el('td', null, (s.pgaFlags || []).join(', ') || 'None'),
        el('td', 'mono', s.bindingRulingRef || '-')
      );
      skuBody.appendChild(tr);
    }

    const certBody = document.getElementById('portalCertsBody');
    clearEl(certBody);
    for (const c of view.originCertificates) {
      const tr = el('tr');
      tr.append(
        el('td', 'mono', `TFCO1 • ${c.id}`),
        el('td', 'mono', c.skuCode),
        el('td', null, `${c.exportCountry} -> ${c.importCountry} (${c.ftaCode})`),
        el('td', null, `RVC ${fmtPct(c.selectedRvcBps)} | Valid until ${c.validUntil}`),
        el('td', null, 'CERTIFIED'),
        el('td', 'mono', c.kid || '-')
      );
      certBody.appendChild(tr);
    }
    for (const sh of view.shipments) {
      const tr = el('tr');
      tr.append(
        el('td', 'mono', `TFLC1 • ${sh.entryNumber}`),
        el('td', 'mono', sh.skuCode || '-'),
        el('td', null, `${sh.originCountry} -> ${sh.destCountry} (${sh.portOfEntry})`),
        el('td', null, `Duty ${fmtUsd(sh.totalDutyCents)} | Landed ${fmtUsd(sh.totalLandedCostCents)}`),
        el('td', null, sh.status),
        el('td', 'mono', sh.kid || '-')
      );
      certBody.appendChild(tr);
    }

    const qBody = document.getElementById('portalQueriesBody');
    clearEl(qBody);
    for (const q of view.queries) {
      const tr = el('tr');
      tr.append(
        el('td', 'mono', q.id),
        el('td', 'mono', q.entryNumber),
        el('td', null, q.subject),
        el('td', null, q.status),
        el('td', null, q.response || 'Awaiting trade officer response')
      );
      qBody.appendChild(tr);
    }
  }

  async function refreshPortal() {
    const view = await portalApi('GET', '/api/portal/view');
    renderView(view);
  }

  document.getElementById('portalLoginForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const inviteId = document.getElementById('portalInviteId').value.trim();
      const pin = document.getElementById('portalPin').value.trim();
      const session = await portalApi('POST', '/api/portal/auth', { inviteId, pin });
      portalToken = session.token;
      await refreshPortal();
      showToast(`Authenticated as ${session.brokerFirm}`);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('portalQueryForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await portalApi('POST', '/api/portal/queries', {
        importerId: document.getElementById('queryImporterId').value,
        entryNumber: document.getElementById('queryEntryNumber').value.trim(),
        subject: document.getElementById('querySubject').value.trim(),
        question: document.getElementById('queryQuestion').value.trim(),
      });
      document.getElementById('querySubject').value = '';
      document.getElementById('queryQuestion').value = '';
      await refreshPortal();
      showToast('Broker inquiry submitted');
    } catch (err) {
      showToast(err.message, true);
    }
  });
})();
