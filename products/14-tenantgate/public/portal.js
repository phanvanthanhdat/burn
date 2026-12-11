const params = new URLSearchParams(window.location.search);
const portalToken = params.get('token') || '';

function esc(v) {
  return String(v ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function toast(msg) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.style.display = 'block';
  clearTimeout(window.__ptToast);
  window.__ptToast = setTimeout(() => {
    el.style.display = 'none';
  }, 3200);
}

async function portalApi(method, path, body) {
  const res = await fetch(path, {
    method,
    headers: {
      Authorization: `Bearer ${portalToken}`,
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {})
    },
    body: body !== undefined ? JSON.stringify(body) : undefined
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data?.message || data?.error || `HTTP ${res.status}`);
  return data;
}

async function loadPortal() {
  if (!portalToken) {
    const errEl = document.getElementById('portalError');
    errEl.style.display = 'block';
    errEl.textContent = 'Missing signed portal token (?token=...). Request a fresh setup link from your SaaS account manager.';
    return;
  }
  try {
    const data = await portalApi('GET', '/api/portal/summary');
    document.getElementById('portalError').style.display = 'none';
    document.getElementById('portalContent').style.display = 'block';
    document.getElementById('portalTenantName').textContent = `${data.tenant.name} — IT Admin SSO & SCIM Portal`;
    document.getElementById('portalScopeBadge').textContent = `Pinned: ${data.tenant.slug}`;
    document.getElementById('portalScimUrl').value = data.scimBaseUrl;

    document.getElementById('portalKpis').innerHTML = [
      ['SSO Enforcement', data.tenant.enforceSso ? 'ENFORCED' : 'OPTIONAL'],
      ['Active Directory Users', `${data.directoryStats.activeUsers}/${data.directoryStats.totalUsers}`],
      ['Synced Groups', data.directoryStats.groups],
      ['Impersonation Policy', data.tenant.impersonationPolicy]
    ]
      .map(([l, v]) => `<div class="card" style="margin:0"><div class="kpi-label">${esc(l)}</div><div class="kpi-val" style="font-size:20px">${esc(v)}</div></div>`)
      .join('');

    document.getElementById('portalConnsBody').innerHTML = data.connections
      .map(
        (c) => `<tr>
        <td><strong>${esc(c.name)}</strong></td>
        <td><span class="pill info">${esc(c.protocol.toUpperCase())}</span></td>
        <td><code>${esc(c.acsUrl || c.callbackUrl || '')}</code></td>
        <td>${c.metadataUrl ? `<a style="color:var(--accent-bright)" href="${esc(c.metadataUrl)}" target="_blank">Download SP XML</a>` : 'OIDC'}</td>
      </tr>`
      )
      .join('');

    document.getElementById('portalImpBody').innerHTML =
      data.impersonations.length === 0
        ? '<tr><td colspan="5" style="color:var(--text-muted)">No break-glass support impersonation requests.</td></tr>'
        : data.impersonations
            .map(
              (i) => `<tr>
            <td><code>${esc(i.ticketRef)}</code></td>
            <td>${esc(i.actorEmail)} &rarr; ${esc(i.targetEmail)}</td>
            <td>${esc(i.reason)}</td>
            <td><span class="pill ${i.status === 'active' ? 'ok' : i.status === 'pending' ? 'warn' : 'err'}">${esc(i.status.toUpperCase())}</span></td>
            <td style="display:flex;gap:6px">
              ${i.status === 'pending' ? `<button class="btn sm emerald" data-p-approve="${esc(i.id)}">Approve</button><button class="btn sm danger" data-p-deny="${esc(i.id)}">Deny</button>` : ''}
              ${i.status === 'active' ? `<button class="btn sm danger" data-p-deny="${esc(i.id)}">Revoke</button>` : ''}
            </td>
          </tr>`
            )
            .join('');
  } catch (err) {
    const errEl = document.getElementById('portalError');
    errEl.style.display = 'block';
    errEl.textContent = `Portal Authorization Error: ${err.message}`;
  }
}

document.getElementById('mintScimBtn').onclick = async () => {
  try {
    const res = await portalApi('POST', '/api/portal/scim-token', { name: 'IT Admin SCIM 2.0 Token' });
    const box = document.getElementById('portalScimTokenBox');
    box.style.display = 'block';
    box.textContent = `SCIM Base URL: ${res.scimBaseUrl}\nBearer Token (save now):\n${res.token}`;
    toast('SCIM 2.0 Bearer Token generated');
  } catch (err) {
    toast(err.message);
  }
};

document.getElementById('portalConnForm').onsubmit = async (e) => {
  e.preventDefault();
  try {
    const proto = document.getElementById('pcProto').value;
    const payload =
      proto === 'saml'
        ? {
            name: document.getElementById('pcName').value,
            protocol: 'saml',
            idpEntityId: document.getElementById('pcIssuer').value,
            idpSsoUrl: document.getElementById('pcEndpoint').value
          }
        : {
            name: document.getElementById('pcName').value,
            protocol: 'oidc',
            issuer: document.getElementById('pcIssuer').value,
            clientId: document.getElementById('pcEndpoint').value
          };
    await portalApi('POST', '/api/portal/connections', payload);
    toast('SSO connection saved');
    e.target.reset();
    await loadPortal();
  } catch (err) {
    toast(err.message);
  }
};

document.addEventListener('click', async (e) => {
  try {
    const ap = e.target.closest('[data-p-approve]');
    if (ap) {
      await portalApi('POST', `/api/portal/impersonation/${ap.dataset.pApprove}/approve`);
      toast('Impersonation approved');
      return loadPortal();
    }
    const dn = e.target.closest('[data-p-deny]');
    if (dn) {
      await portalApi('POST', `/api/portal/impersonation/${dn.dataset.pDeny}/deny`);
      toast('Impersonation denied/revoked');
      return loadPortal();
    }
  } catch (err) {
    toast(err.message);
  }
});

loadPortal();
