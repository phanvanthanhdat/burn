'use strict';

(function () {
  const parts = window.location.pathname.split('/').filter(Boolean);
  const slug = parts[1] || '';
  let portalToken = '';

  function el(tag, attrs, text) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (k === 'className') node.className = v;
        else node.setAttribute(k, v);
      }
    }
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clearNode(node) {
    while (node && node.firstChild) node.removeChild(node.firstChild);
  }

  function showToast(msg) {
    const t = document.getElementById('toast');
    t.textContent = msg;
    t.classList.add('show');
    setTimeout(() => t.classList.remove('show'), 3000);
  }

  async function portalApi(url, opts) {
    const options = opts || {};
    const headers = Object.assign({ 'Content-Type': 'application/json' }, options.headers || {});
    if (portalToken) headers.Authorization = `Bearer ${portalToken}`;
    const res = await fetch(url, {
      method: options.method || 'GET',
      headers,
      body: options.body ? JSON.stringify(options.body) : undefined,
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  async function loadPortalData() {
    const data = await portalApi(`/api/portal/${encodeURIComponent(slug)}/data`);
    document.getElementById('portalTitle').textContent = data.portal.title;
    const select = document.getElementById('portalBlueprintSelect');
    clearNode(select);
    for (const bp of data.blueprints || []) {
      select.appendChild(el('option', { value: bp.id }, `${bp.name} (${bp.maskedFieldCount} PII masked)`));
    }

    const tbody = document.getElementById('portalRunsTbody');
    clearNode(tbody);
    for (const r of (data.runs || []).slice().reverse()) {
      const tr = el('tr');
      tr.appendChild(el('td', { className: 'mono' }, r.exportNumber));
      tr.appendChild(el('td', null, r.blueprintName));
      tr.appendChild(el('td', null, r.format.toUpperCase()));
      tr.appendChild(el('td', null, r.rowCount));
      tr.appendChild(el('td', { className: 'mono' }, r.watermarkTag));
      const tdDl = el('td');
      const activeLink = (r.downloadLinks || []).find((l) => l.status === 'active');
      if (activeLink) {
        tdDl.appendChild(
          el('a', { className: 'btn', href: `/api/downloads/${activeLink.token}`, target: '_blank', rel: 'noopener' }, 'Download')
        );
      } else {
        tdDl.appendChild(el('span', { className: 'badge badge-warn' }, 'Expired/Used'));
      }
      tr.appendChild(tdDl);
      tbody.appendChild(tr);
    }
  }

  document.getElementById('unlockBtn').addEventListener('click', async () => {
    const errEl = document.getElementById('authError');
    errEl.textContent = '';
    try {
      const pin = document.getElementById('pinInput').value;
      const res = await portalApi(`/api/portal/${encodeURIComponent(slug)}/auth`, {
        method: 'POST',
        body: { pin },
      });
      portalToken = res.token;
      document.getElementById('authCard').classList.add('hidden');
      document.getElementById('portalContent').classList.remove('hidden');
      await loadPortalData();
    } catch (err) {
      errEl.textContent = err.message;
    }
  });

  document.getElementById('portalGenerateBtn').addEventListener('click', async () => {
    try {
      const blueprintId = document.getElementById('portalBlueprintSelect').value;
      const format = document.getElementById('portalFormatSelect').value;
      await portalApi(`/api/portal/${encodeURIComponent(slug)}/export`, {
        method: 'POST',
        body: { blueprintId, format },
      });
      showToast('Fresh certified report generated');
      await loadPortalData();
    } catch (err) {
      showToast(err.message);
    }
  });
})();
