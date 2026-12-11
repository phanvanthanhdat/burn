'use strict';

(() => {
  const slug = window.location.pathname.replace(/^\/portal\//, '').replace(/\/+$/, '');
  let portalToken = '';

  const el = (id) => document.getElementById(id);

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function makeEl(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  async function loadPortalData() {
    const res = await fetch(`/api/portal/${encodeURIComponent(slug)}/data`, {
      headers: { authorization: `Bearer ${portalToken}` },
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.message || 'Unable to load portal data');

    el('portalTitle').textContent = `${data.consumerName} — Data SLA Portal`;
    el('portalBadge').textContent = `${data.healthyCount}/${data.datasetCount} Healthy`;
    el('portalBadge').className = data.failingCount > 0 ? 'status-pill fail' : 'status-pill ok';

    const tbody = el('portalDatasetsBody');
    clearNode(tbody);
    for (const d of data.datasets || []) {
      const tr = document.createElement('tr');
      tr.appendChild(makeEl('td', '', `${d.name} (${d.datasetKey})`));
      tr.appendChild(makeEl('td', '', d.domain));
      tr.appendChild(makeEl('td', '', d.tier.toUpperCase()));
      tr.appendChild(makeEl('td', '', `${d.freshnessSlaMinutes}m`));
      tr.appendChild(makeEl('td', '', d.status));
      tr.appendChild(makeEl('td', '', `${d.healthScore}%`));
      tr.appendChild(makeEl('td', '', `${d.downstreamAffectedCount} nodes`));
      tbody.appendChild(tr);
    }

    const incList = el('portalIncidentsList');
    clearNode(incList);
    if (!data.incidents?.length) {
      incList.appendChild(makeEl('div', 'stack-meta', 'No open or recent incidents.'));
    } else {
      for (const i of data.incidents) {
        const item = makeEl('div', 'stack-item');
        item.appendChild(makeEl('div', '', `${i.datasetKey}: ${i.title}`));
        item.appendChild(makeEl('span', 'status-pill warn', `${i.severity} · ${i.status}`));
        incList.appendChild(item);
      }
    }

    el('portalCertOutput').textContent = JSON.stringify(data.certificates || [], null, 2);
  }

  el('portalPinForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const pin = el('portalPinInput').value.trim();
    const errBox = el('portalAuthError');
    errBox.className = 'toast error hidden';
    try {
      const res = await fetch(`/api/portal/${encodeURIComponent(slug)}/auth`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ pin }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.message || 'Authentication failed');
      portalToken = data.token;
      el('portalAuthPanel').className = 'panel hidden';
      el('portalContent').className = '';
      await loadPortalData();
    } catch (err) {
      errBox.textContent = err.message;
      errBox.className = 'toast error';
    }
  });

  el('portalCertBtn').addEventListener('click', async () => {
    try {
      const res = await fetch(`/api/portal/${encodeURIComponent(slug)}/certify-sla`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${portalToken}`,
        },
        body: JSON.stringify({}),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.message || 'Certification failed');
      el('portalCertOutput').textContent = JSON.stringify(data.certificate, null, 2);
    } catch (err) {
      el('portalCertOutput').textContent = err.message;
    }
  });
})();
