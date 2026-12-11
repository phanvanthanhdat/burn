(function () {
  'use strict';

  const parts = window.location.pathname.split('/').filter(Boolean);
  const slug = parts[0] === 'portal' && parts[1] ? decodeURIComponent(parts[1]) : 'meridian-soc2-type2-2026';
  let portalToken = '';

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clearNode(node) {
    while (node && node.firstChild) node.removeChild(node.firstChild);
  }

  function showBanner(msg, kind) {
    const b = document.getElementById('portal-banner');
    b.className = 'status-banner visible';
    if (kind === 'error') b.classList.add('error');
    if (kind === 'success') b.classList.add('success');
    b.textContent = msg;
  }

  async function portalFetch(urlPath, opts = {}) {
    const headers = Object.assign({}, opts.headers || {});
    if (portalToken) headers['X-Portal-Token'] = portalToken;
    if (opts.body) headers['Content-Type'] = 'application/json';
    const resp = await fetch(urlPath, {
      method: opts.method || 'GET',
      headers,
      body: opts.body ? JSON.stringify(opts.body) : undefined,
    });
    const data = await resp.json();
    if (!resp.ok) {
      throw new Error(data.message || data.error || `HTTP ${resp.status}`);
    }
    return data;
  }

  function renderView(data) {
    document.getElementById('portal-title').textContent = data.portal.name;
    document.getElementById('portal-sub').textContent = `${data.organizationName} · Auditor Firm: ${data.portal.auditorFirm} · Frameworks: ${(data.portal.allowedFrameworks || []).join(', ')}`;

    const kpis = document.getElementById('portal-kpis');
    clearNode(kpis);
    for (const fw of data.frameworks || []) {
      const card = el('div', 'kpi-card');
      card.appendChild(el('div', 'kpi-label', `${fw.framework} Readiness`));
      card.appendChild(el('div', 'kpi-value', `${fw.readinessScore}%`));
      card.appendChild(el('div', 'kpi-sub', `${fw.counts.passing}/${fw.counts.total} passing · ${fw.pbcSummary.accepted}/${fw.pbcSummary.total} PBC accepted`));
      kpis.appendChild(card);
    }

    const cBody = document.getElementById('portal-controls-body');
    clearNode(cBody);
    for (const c of data.controls || []) {
      const tr = el('tr');
      tr.appendChild(el('td', 'mono', c.controlCode));
      tr.appendChild(el('td', '', c.title));
      tr.appendChild(el('td', '', c.severity));
      tr.appendChild(el('td', '', c.status));
      tr.appendChild(el('td', 'mono', (c.lastTestedAt || 'Never').slice(0, 19)));
      tr.appendChild(el('td', 'mono', (c.ruleVersionSha256 || '').slice(0, 14)));
      cBody.appendChild(tr);
    }

    const pBody = document.getElementById('portal-pbc-body');
    clearNode(pBody);
    for (const p of data.pbcRequests || []) {
      const tr = el('tr');
      tr.appendChild(el('td', 'mono', p.pbcCode));
      tr.appendChild(el('td', '', p.title));
      tr.appendChild(el('td', '', p.status));
      tr.appendChild(el('td', 'mono', p.evidenceBundleSha256 ? p.evidenceBundleSha256.slice(0, 14) : '-'));
      tr.appendChild(el('td', 'mono', p.certificateId || '-'));
      const actTd = el('td', 'inline-actions');
      if (p.status === 'submitted') {
        const acc = el('button', 'btn btn-sm btn-success', 'Accept');
        acc.type = 'button';
        acc.addEventListener('click', async () => {
          try {
            const res = await portalFetch(`/api/public/portals/${encodeURIComponent(slug)}/pbc/${encodeURIComponent(p.id)}/review`, {
              method: 'POST',
              body: { decision: 'accept', notes: 'Accepted in External Auditor PBC Room' },
            });
            showBanner(`Accepted ${p.pbcCode} (${res.certificate.certId})`, 'success');
            await loadPortalView();
          } catch (err) {
            showBanner(err.message, 'error');
          }
        });
        actTd.appendChild(acc);
      }
      tr.appendChild(actTd);
      pBody.appendChild(tr);
    }

    const rBody = document.getElementById('portal-runs-body');
    clearNode(rBody);
    for (const r of data.recentTestRuns || []) {
      const tr = el('tr');
      tr.appendChild(el('td', 'mono', r.id));
      tr.appendChild(el('td', 'mono', r.controlCode));
      tr.appendChild(el('td', '', r.status));
      tr.appendChild(el('td', 'mono', (r.snapshotSha256 || '').slice(0, 14)));
      tr.appendChild(el('td', 'mono', r.certificateId || '-'));
      rBody.appendChild(tr);
    }
  }

  async function loadPortalView() {
    const data = await portalFetch(`/api/public/portals/${encodeURIComponent(slug)}/view`);
    document.getElementById('unlock-panel').classList.add('hidden');
    document.getElementById('portal-content').classList.remove('hidden');
    renderView(data);
  }

  document.addEventListener('DOMContentLoaded', () => {
    document.getElementById('portal-slug-badge').textContent = slug;

    document.getElementById('portal-unlock-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const pin = document.getElementById('portal-pin-input').value.trim();
        const res = await portalFetch(`/api/public/portals/${encodeURIComponent(slug)}/unlock`, {
          method: 'POST',
          body: { pin },
        });
        portalToken = res.token;
        showBanner('Auditor PBC Room unlocked via EFAP1 token.', 'success');
        await loadPortalView();
      } catch (err) {
        showBanner(err.message, 'error');
      }
    });

    document.getElementById('portal-new-pbc-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const res = await portalFetch(`/api/public/portals/${encodeURIComponent(slug)}/pbc`, {
          method: 'POST',
          body: {
            title: document.getElementById('portal-pbc-title').value.trim(),
            description: document.getElementById('portal-pbc-desc').value.trim(),
          },
        });
        showBanner(`Submitted new auditor PBC request ${res.pbc.pbcCode}`, 'success');
        document.getElementById('portal-pbc-title').value = '';
        document.getElementById('portal-pbc-desc').value = '';
        await loadPortalView();
      } catch (err) {
        showBanner(err.message, 'error');
      }
    });
  });
})();
