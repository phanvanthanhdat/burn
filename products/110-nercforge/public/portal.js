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
        `Facility: ${data.facility.name} | NCR: ${data.facility.ncrId} | ESP: ${data.facility.espId} | Impact: ${data.facility.impactRating} | Gate: ${data.gate.decision} (${data.gate.readinessScore}%)`
      )
    );

    const patchWrap = qs('#portalPatchWrap');
    clearEl(patchWrap);
    patchWrap.appendChild(
      buildSimpleTable(
        ['ID', 'BES Asset', 'Advisory', 'CVE', '35d SLA', 'Status'],
        (data.patchSummaries || []).map((p) => [p.id, p.besAssetId, p.advisoryId, p.cveId, p.slaStatus, p.status])
      )
    );

    const baseWrap = qs('#portalBaselineWrap');
    clearEl(baseWrap);
    baseWrap.appendChild(
      buildSimpleTable(
        ['ID', 'BES Asset', 'OS / Firmware', 'TCA', 'Drift', 'Status'],
        (data.baselineSummaries || []).map((b) => [
          b.id,
          b.besAssetId,
          b.osFirmwareVersion,
          b.isTransientCyberAsset ? 'YES' : 'NO',
          b.driftDetected ? 'DRIFT' : 'CLEAN',
          b.status,
        ])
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
        qs('#portalStatusMsg').textContent = `Authenticated as ${res.portalRole} for ${res.facilityId}`;
        await loadDossier();
      } catch (err) {
        qs('#portalStatusMsg').textContent = err.message;
      }
    });

    qs('#portalVendorForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      if (!portalToken) {
        qs('#portalStatusMsg').textContent = 'Authenticate first to submit CIP-013 vendor attestation.';
        return;
      }
      const fd = new FormData(ev.target);
      const payload = Object.fromEntries(fd.entries());
      payload.incidentNotificationClause = true;
      payload.coordinatedResponseClause = true;
      payload.accessRevocationNoticeClause = true;
      payload.vulnDisclosureClause = true;
      payload.softwareIntegrityClause = true;
      payload.vendorRemoteAccessClause = true;
      try {
        await portalApi('POST', '/api/portal/vendor-submission', payload);
        ev.target.reset();
        qs('#portalStatusMsg').textContent = 'CIP-013-2 supply-chain vendor attestation submitted.';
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
        qs('#portalStatusMsg').textContent = 'Portal session signed out and JTI revoked.';
      } catch (err) {
        qs('#portalStatusMsg').textContent = err.message;
      }
    });
  });
})();
