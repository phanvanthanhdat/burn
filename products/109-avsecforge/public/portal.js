'use strict';

(() => {
  let portalToken = '';

  const qs = (sel) => document.querySelector(sel);

  function clearEl(el) {
    if (!el) return;
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function createEl(tag, text, className) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function buildSimpleTable(headers, rows) {
    const table = document.createElement('table');
    const thead = document.createElement('thead');
    const trH = document.createElement('tr');
    headers.forEach((h) => trH.appendChild(createEl('th', h)));
    thead.appendChild(trH);
    table.appendChild(thead);

    const tbody = document.createElement('tbody');
    if (rows.length === 0) {
      const tr = document.createElement('tr');
      const td = createEl('td', 'No records');
      td.colSpan = headers.length;
      tr.appendChild(td);
      tbody.appendChild(tr);
    } else {
      rows.forEach((cols) => {
        const tr = document.createElement('tr');
        cols.forEach((val) => tr.appendChild(createEl('td', val)));
        tbody.appendChild(tr);
      });
    }
    table.appendChild(tbody);
    return table;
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
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  async function loadDossier() {
    const data = await portalApi('GET', '/api/portal/dossier');
    const summaryWrap = qs('#portalSummaryWrap');
    clearEl(summaryWrap);
    summaryWrap.appendChild(
      createEl(
        'p',
        `Program: ${data.program.name} | Approval: ${data.program.orgApprovalNumber} | ICAO24: ${data.program.referenceIcao24} | Gate: ${data.gate.decision} (${data.gate.readinessScore}%)`
      )
    );

    const sraWrap = qs('#portalSraWrap');
    clearEl(sraWrap);
    sraWrap.appendChild(
      buildSimpleTable(
        ['ID', 'Asset', 'Safety / DAL', 'SAL', 'Residual', 'Status'],
        (data.sraSummaries || []).map((s) => [s.id, s.assetName, `${s.safetyEffect} (${s.requiredDal})`, s.salLevel, s.residualRisk, s.status])
      )
    );

    const flsWrap = qs('#portalFlsWrap');
    clearEl(flsWrap);
    flsWrap.appendChild(
      buildSimpleTable(
        ['Part No', 'LRU', 'DAL', 'SecVer', 'CRC32', 'Status'],
        (data.flsSummaries || []).map((f) => [f.flsPartNumber, f.lruTarget, f.dalLevel, `v${f.securityVersion}`, f.luhCrc32, f.status])
      )
    );
  }

  document.addEventListener('DOMContentLoaded', () => {
    qs('#portalAuthForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const fd = new FormData(ev.target);
      try {
        const res = await portalApi('POST', '/api/portal/auth', Object.fromEntries(fd.entries()));
        portalToken = res.token;
        qs('#portalStatusMsg').textContent = `Authenticated as ${res.recipientName} (${res.recipientRole})`;
        await loadDossier();
      } catch (err) {
        qs('#portalStatusMsg').textContent = err.message;
      }
    });

    qs('#portalSupplierForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      if (!portalToken) {
        qs('#portalStatusMsg').textContent = 'Authenticate first to submit supplier attestation.';
        return;
      }
      const fd = new FormData(ev.target);
      const payload = Object.fromEntries(fd.entries());
      payload.partIsFlowdownSigned = true;
      payload.sbomDelivered = true;
      payload.do326aEvidenceAttached = true;
      try {
        await portalApi('POST', '/api/portal/supplier-submission', payload);
        ev.target.reset();
        qs('#portalStatusMsg').textContent = 'IS.D.OR.235 supplier attestation submitted.';
        await loadDossier();
      } catch (err) {
        qs('#portalStatusMsg').textContent = err.message;
      }
    });

    qs('#portalLogoutBtn').addEventListener('click', async () => {
      if (!portalToken) return;
      try {
        await portalApi('POST', '/api/portal/logout', {});
        portalToken = '';
        qs('#portalStatusMsg').textContent = 'Session signed out and JTI revoked.';
      } catch (err) {
        qs('#portalStatusMsg').textContent = err.message;
      }
    });
  });
})();
