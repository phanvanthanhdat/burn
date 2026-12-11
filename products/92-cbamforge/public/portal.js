'use strict';

(function () {
  let portalToken = null;
  let sessionRole = null;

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
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function showToast(msg) {
    const t = document.getElementById('toast');
    t.textContent = msg;
    t.classList.add('visible');
    clearTimeout(showToast._timer);
    showToast._timer = setTimeout(() => t.classList.remove('visible'), 3600);
  }

  async function portalApi(method, url, body) {
    const headers = {};
    if (portalToken) headers.Authorization = `Bearer ${portalToken}`;
    const opts = { method, headers };
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(url, opts);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `Portal error (${res.status})`);
    return data;
  }

  async function loadWorkspace() {
    const data = await portalApi('GET', '/api/portal/workspace');
    sessionRole = data.session.role;
    document.getElementById('partnerHeader').textContent = `${data.session.organizationName} (${data.session.role})`;

    const instBody = document.getElementById('portalInstBody');
    const instSel = document.getElementById('pInstId');
    clearNode(instBody);
    clearNode(instSel);
    for (const inst of data.installations) {
      const tr = el('tr');
      tr.appendChild(el('td', null, inst.id));
      tr.appendChild(el('td', null, inst.name));
      tr.appendChild(el('td', null, inst.countryCode));
      tr.appendChild(el('td', null, inst.sector));
      tr.appendChild(el('td', null, inst.productionRoute));
      instBody.appendChild(tr);
      instSel.appendChild(el('option', { value: inst.id }, `${inst.name} (${inst.id})`));
    }

    const discBody = document.getElementById('portalDiscBody');
    clearNode(discBody);
    for (const d of data.disclosures) {
      const tr = el('tr');
      tr.appendChild(el('td', null, d.id));
      tr.appendChild(el('td', null, d.installationName));
      tr.appendChild(el('td', null, d.cnCode));
      tr.appendChild(el('td', null, d.totalDirectSeeGco2ePerUnit));
      tr.appendChild(el('td', null, d.verificationStatus));
      const tdAct = el('td');
      if (sessionRole === 'ACCREDITED_VERIFIER' && d.verificationStatus !== 'ACTUAL_VERIFIED') {
        const btn = el('button', { className: 'btn btn-sm', type: 'button' }, 'Verify (CBEM1)');
        btn.addEventListener('click', async () => {
          try {
            await portalApi('POST', `/api/portal/disclosures/${encodeURIComponent(d.id)}/verify`, {});
            showToast(`Verified ${d.id}`);
            await loadWorkspace();
          } catch (err) {
            showToast(err.message);
          }
        });
        tdAct.appendChild(btn);
      } else {
        tdAct.appendChild(el('span', { className: 'kpi-label' }, d.certificate?.kid || '—'));
      }
      tr.appendChild(tdAct);
      discBody.appendChild(tr);
    }
  }

  document.addEventListener('DOMContentLoaded', () => {
    document.getElementById('portalLoginForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const fd = new FormData(ev.target);
      try {
        const res = await portalApi('POST', '/api/portal/login', {
          inviteId: fd.get('inviteId'),
          pin: fd.get('pin'),
        });
        portalToken = res.token;
        document.getElementById('loginCard').classList.add('view-panel');
        document.getElementById('workspaceSection').classList.add('active');
        await loadWorkspace();
        showToast(`Signed in as ${res.role}`);
      } catch (err) {
        showToast(err.message);
      }
    });

    document.getElementById('portalDisclosureForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const fd = new FormData(ev.target);
      try {
        await portalApi('POST', '/api/portal/disclosures', {
          installationId: fd.get('installationId'),
          cnCode: fd.get('cnCode'),
          reportingYear: Number(fd.get('reportingYear')),
          directSeeGco2ePerUnit: Number(fd.get('directSeeGco2ePerUnit')),
          indirectSeeGco2ePerUnit: Number(fd.get('indirectSeeGco2ePerUnit')),
        });
        showToast('Emissions disclosure submitted for ISO 14065 verification');
        await loadWorkspace();
      } catch (err) {
        showToast(err.message);
      }
    });

    document.getElementById('logoutBtn').addEventListener('click', () => {
      portalToken = null;
      sessionRole = null;
      document.getElementById('loginCard').classList.remove('view-panel');
      document.getElementById('workspaceSection').classList.remove('active');
    });
  });
})();
