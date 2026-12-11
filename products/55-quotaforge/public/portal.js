'use strict';

(function () {
  const slug = window.location.pathname.replace(/^\/portal\//, '').replace(/\/+$/, '');
  let portalToken = '';

  function el(id) {
    return document.getElementById(id);
  }

  function clearNode(node) {
    while (node && node.firstChild) node.removeChild(node.firstChild);
  }

  function makeCell(text) {
    const td = document.createElement('td');
    td.textContent = text === null || text === undefined ? '' : String(text);
    return td;
  }

  function makeBadge(text, variant) {
    const span = document.createElement('span');
    span.className = `badge badge-${variant}`;
    span.textContent = String(text);
    return span;
  }

  function renderSummary(data) {
    el('portalHeading').textContent = data.portalTitle || `${data.companyName} Plan Inspector`;
    el('portalSub').textContent = `${data.organizationName} · Tenant: ${data.tenantId} · Hash: ${(data.entitlementHash || '').slice(0, 14)}`;

    const kpis = el('portalKpis');
    clearNode(kpis);
    const items = [
      { label: 'Active Plan', value: data.planName, sub: `${data.planKey} v${data.planVersion} (${data.billingCycle})` },
      { label: 'Account Status', value: data.status, sub: `${(data.addons || []).length} active add-on(s)` },
      { label: 'Assigned Seats', value: String((data.seats || []).length), sub: 'Named seat allocations' },
      { label: 'Custom Grants', value: String((data.approvedGrants || []).length), sub: 'Approved enterprise overrides' },
    ];
    for (const item of items) {
      const card = document.createElement('div');
      card.className = 'kpi-card';
      const l = document.createElement('div');
      l.className = 'kpi-label';
      l.textContent = item.label;
      const v = document.createElement('div');
      v.className = 'kpi-value';
      v.textContent = item.value;
      const s = document.createElement('div');
      s.className = 'kpi-sub';
      s.textContent = item.sub;
      card.append(l, v, s);
      kpis.appendChild(card);
    }

    const entBody = el('portalEntBody');
    clearNode(entBody);
    for (const ent of data.entitlements || []) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(`${ent.featureName} (${ent.featureKey})`));
      tr.appendChild(makeCell(ent.type));
      const tdEn = document.createElement('td');
      tdEn.appendChild(makeBadge(ent.enabled ? 'ENABLED' : 'LOCKED', ent.enabled ? 'ok' : 'danger'));
      tr.appendChild(tdEn);
      const usageTxt = ent.type === 'boolean'
        ? '—'
        : ent.unlimited
          ? `${ent.used} / Unlimited ${ent.unit}`
          : `${ent.used} / ${ent.limit} ${ent.unit} (${ent.utilizationPct}%)`;
      tr.appendChild(makeCell(usageTxt));
      tr.appendChild(makeCell(ent.overageMode || 'feature flag'));
      entBody.appendChild(tr);
    }

    const seatsBody = el('portalSeatsBody');
    clearNode(seatsBody);
    for (const s of data.seats || []) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(s.featureKey));
      tr.appendChild(makeCell(s.userEmail || s.userId));
      tr.appendChild(makeCell(s.roleLabel));
      seatsBody.appendChild(tr);
    }

    const grantsBody = el('portalGrantsBody');
    clearNode(grantsBody);
    for (const g of data.approvedGrants || []) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(g.contractRef));
      tr.appendChild(makeCell(g.title));
      tr.appendChild(makeCell((g.expiresAt || '').slice(0, 10)));
      grantsBody.appendChild(tr);
    }

    el('portalAuthCard').classList.add('hidden');
    el('portalContent').classList.remove('hidden');
    if (data.allowSnapshotDownload) {
      el('downloadCertBtn').classList.remove('hidden');
    }
  }

  async function unlockPortal(pin) {
    const authRes = await fetch(`/api/portal/${encodeURIComponent(slug)}/auth`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pin }),
    });
    const authData = await authRes.json();
    if (!authRes.ok) {
      throw new Error(authData.error || 'Authentication failed');
    }
    portalToken = authData.token;
    const sumRes = await fetch(`/api/portal/${encodeURIComponent(slug)}/summary`, {
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    const sumData = await sumRes.json();
    if (!sumRes.ok) {
      throw new Error(sumData.error || 'Failed to load plan summary');
    }
    renderSummary(sumData);
  }

  document.addEventListener('DOMContentLoaded', () => {
    el('portalPinForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      el('portalAuthError').textContent = '';
      try {
        await unlockPortal(el('portalPinInput').value.trim());
      } catch (err) {
        el('portalAuthError').textContent = err.message;
      }
    });

    el('downloadCertBtn').addEventListener('click', async () => {
      if (!portalToken) return;
      try {
        const res = await fetch(`/api/portal/${encodeURIComponent(slug)}/snapshot`, {
          method: 'POST',
          headers: { Authorization: `Bearer ${portalToken}` },
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Failed to seal certificate');
        el('portalCertOutput').textContent = JSON.stringify(data.certificate, null, 2);
      } catch (err) {
        el('portalCertOutput').textContent = `Error: ${err.message}`;
      }
    });
  });
})();
