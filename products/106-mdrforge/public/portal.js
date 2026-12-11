'use strict';

(function () {
  let portalToken = null;
  let activeDeviceId = null;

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

  function showToast(msg, isError) {
    const t = document.getElementById('portalToast');
    t.textContent = msg;
    t.className = isError ? 'toast error' : 'toast';
  }

  async function loadPortalView() {
    const res = await fetch('/api/portal/view', {
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.message || 'Portal session failed');

    activeDeviceId = data.gate.deviceId;
    document.getElementById('portalWorkspace').classList.remove('hidden');
    document.getElementById('portalReviewerHeader').textContent =
      `${data.reviewer.organization} — ${data.reviewer.reviewerName} (${data.reviewer.reviewerRole})`;

    const badge = document.getElementById('portalGateBadge');
    badge.textContent = data.gate.decision;
    badge.className = `badge ${data.gate.decision === 'PASS' ? 'pass' : 'blocked'}`;

    document.getElementById('portalDeviceSummary').textContent =
      `${data.gate.deviceName} v${data.gate.version} | UDI-DI: ${data.gate.udiDi} | EU MDR: ${data.gate.classification.euMdrClass} | FDA: ${data.gate.classification.fdaClass} | Readiness: ${data.gate.readinessPct}%`;

    const ctrlList = document.getElementById('portalControlsList');
    ctrlList.replaceChildren();
    for (const c of (data.controls || []).slice(0, 12)) {
      const item = el('div', { className: 'list-item' });
      item.appendChild(el('span', null, `${c.code} — ${c.section}`));
      item.appendChild(el('span', { className: `badge ${c.status === 'IMPLEMENTED' ? 'pass' : 'warn'}` }, c.status));
      ctrlList.appendChild(item);
    }

    const obsList = document.getElementById('portalObsList');
    obsList.replaceChildren();
    for (const o of data.observations || []) {
      const item = el('div', { className: 'list-item' });
      const left = el('div');
      left.appendChild(el('strong', null, `${o.severity} · ${o.clauseRef}`));
      left.appendChild(el('div', { className: 'muted' }, o.finding));
      item.appendChild(left);
      obsList.appendChild(item);
    }
  }

  document.getElementById('portalLoginForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      const res = await fetch('/api/portal/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          inviteId: fd.get('inviteId'),
          pin: fd.get('pin'),
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.message || 'Authentication failed');
      portalToken = data.token;
      showToast('Scoped reviewer session authenticated');
      await loadPortalView();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('portalObsForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      const res = await fetch('/api/portal/observations', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${portalToken}`,
        },
        body: JSON.stringify({
          deviceId: activeDeviceId,
          severity: fd.get('severity'),
          clauseRef: fd.get('clauseRef'),
          finding: fd.get('finding'),
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.message || 'Submission failed');
      showToast(`Observation ${data.id} recorded`);
      e.target.reset();
      await loadPortalView();
    } catch (err) {
      showToast(err.message, true);
    }
  });
})();
