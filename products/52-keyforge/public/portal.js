'use strict';

(function () {
  const state = {
    token: null,
    slug: new URLSearchParams(window.location.search).get('slug') || '',
  };

  function el(tag, attrs, text) {
    const node = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach((k) => {
        if (k === 'className') node.className = attrs[k];
        else node.setAttribute(k, attrs[k]);
      });
    }
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function showBanner(msg, isError) {
    const b = document.getElementById('portalBanner');
    b.textContent = msg;
    b.className = isError ? 'status-banner error' : 'status-banner';
  }

  async function loadSession() {
    const resp = await fetch('/api/portal/session', {
      headers: { Authorization: 'Bearer ' + state.token },
    });
    const data = await resp.json();
    if (!resp.ok) {
      throw new Error((data.error && data.error.message) || 'Session expired');
    }

    document.getElementById('portalLoginCard').classList.add('hidden');
    document.getElementById('portalWorkspace').classList.remove('hidden');
    document.getElementById('portalOrgTitle').textContent = data.partnerOrg + ' — Credential Portal';
    document.getElementById('portalOrgSub').textContent = 'Host Organization: ' + data.organizationName;

    const idBody = document.getElementById('portalIdentitiesBody');
    clearNode(idBody);
    (data.identities || []).forEach((nhi) => {
      const tr = el('tr');
      tr.appendChild(el('td', null, nhi.name));
      tr.appendChild(el('td', null, nhi.environment));
      tr.appendChild(el('td', null, nhi.status));
      tr.appendChild(el('td', { className: 'mono' }, nhi.prefixHint));
      tr.appendChild(el('td', null, nhi.nextRotationDueAt ? nhi.nextRotationDueAt.slice(0, 10) : '-'));

      const tdAction = el('td');
      const form = el('form', { className: 'inline-actions' });
      const inp = el('input', { type: 'password', placeholder: 'New high-entropy key', required: 'required' });
      const btn = el('button', { className: 'btn btn-primary btn-sm', type: 'submit' }, 'Stage Rotation');
      form.appendChild(inp);
      form.appendChild(btn);
      form.addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
          const r = await fetch('/api/portal/identities/' + encodeURIComponent(nhi.id) + '/rotate', {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              Authorization: 'Bearer ' + state.token,
            },
            body: JSON.stringify({ newSecret: inp.value, reason: 'partner_portal_rotation' }),
          });
          const out = await r.json();
          if (!r.ok) throw new Error((out.error && out.error.message) || 'Rotation failed');
          inp.value = '';
          showBanner('Zero-knowledge rotation staged (' + out.rotation.id + '). Grace window active until ' + out.rotation.graceEndsAt);
          await loadSession();
        } catch (err) {
          showBanner(err.message, true);
        }
      });
      tdAction.appendChild(form);
      tr.appendChild(tdAction);
      idBody.appendChild(tr);
    });

    const rotBody = document.getElementById('portalRotationsBody');
    clearNode(rotBody);
    (data.rotations || []).forEach((rot) => {
      const tr = el('tr');
      tr.appendChild(el('td', { className: 'mono' }, rot.id));
      tr.appendChild(el('td', null, rot.identityName));
      tr.appendChild(el('td', null, rot.stage));
      tr.appendChild(el('td', { className: 'mono' }, rot.newPrefixHint));
      tr.appendChild(el('td', null, rot.graceEndsAt ? rot.graceEndsAt.slice(0, 16) : '-'));
      tr.appendChild(el('td', { className: 'mono' }, rot.certificateId || 'pending'));
      rotBody.appendChild(tr);
    });
  }

  document.getElementById('portalSlugInput').value = state.slug;

  document.getElementById('portalAuthForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const slug = document.getElementById('portalSlugInput').value.trim();
      const pin = document.getElementById('portalPinInput').value.trim();
      const resp = await fetch('/api/portal/auth', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ slug, pin }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error((data.error && data.error.message) || 'Authentication failed');
      state.token = data.token;
      state.slug = data.slug;
      showBanner('Authenticated as ' + data.partnerOrg);
      await loadSession();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('portalReportBtn').addEventListener('click', () => {
    if (!state.token) return;
    window.open('/api/portal/report.html?token=' + encodeURIComponent(state.token), '_blank');
  });

  document.getElementById('portalLogoutBtn').addEventListener('click', () => {
    state.token = null;
    document.getElementById('portalWorkspace').classList.add('hidden');
    document.getElementById('portalLoginCard').classList.remove('hidden');
    showBanner('Partner session locked.');
  });
})();
