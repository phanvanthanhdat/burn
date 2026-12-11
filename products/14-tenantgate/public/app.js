const DEFAULT_KEY = 'tg_adm_dev_admin_key_2026';

let apiKey = localStorage.getItem('tenantgate_api_key') || DEFAULT_KEY;
let cache = {
  tenants: [],
  connections: [],
  users: [],
  groups: [],
  sessions: [],
  tuples: [],
  impersonations: [],
  keys: [],
  webhooks: [],
  audit: []
};
let sseSource = null;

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
  clearTimeout(window.__tgToast);
  window.__tgToast = setTimeout(() => {
    el.style.display = 'none';
  }, 3500);
}

async function api(method, path, body) {
  const res = await fetch(path, {
    method,
    headers: {
      Authorization: `Bearer ${apiKey}`,
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {})
    },
    body: body !== undefined ? JSON.stringify(body) : undefined
  });
  const data = res.status === 204 ? null : await res.json();
  if (!res.ok) {
    throw new Error(data?.message || data?.error || `HTTP ${res.status}`);
  }
  return data;
}

function setActiveView(view) {
  document.querySelectorAll('.nav button').forEach((b) => b.classList.toggle('active', b.dataset.view === view));
  document.querySelectorAll('.view').forEach((v) => v.classList.toggle('active', v.id === `view-${view}`));
  const titles = {
    overview: 'Overview & Security Posture',
    sso: 'Tenants & Enterprise SSO Broker',
    scim: 'SCIM 2.0 Directory Sync & Sessions',
    policy: 'RBAC / ReBAC / ABAC Policy Studio',
    impersonation: 'Audited Support Impersonation Studio',
    keys: 'Webhooks, Scoped Keys & Ed25519 JWKS',
    audit: 'Tamper-Evident Audit Chain & SOC2 Exports'
  };
  document.getElementById('pageTitle').textContent = titles[view] || 'TenantGate';
}

function connectSse() {
  if (sseSource) sseSource.close();
  const statusEl = document.getElementById('sseStatus');
  sseSource = new EventSource(`/api/stream?apiKey=${encodeURIComponent(apiKey)}`);
  sseSource.addEventListener('connected', () => {
    statusEl.className = 'pill ok';
    statusEl.textContent = 'SSE Live Connected';
  });
  const events = [
    'sso.login.succeeded',
    'sso.login.failed',
    'scim.user.provisioned',
    'scim.user.deprovisioned',
    'scim.group.synced',
    'policy.denied',
    'impersonation.requested',
    'impersonation.approved',
    'impersonation.revoked',
    'keys.rotated'
  ];
  for (const ev of events) {
    sseSource.addEventListener(ev, (e) => {
      const feed = document.getElementById('liveFeed');
      const item = document.createElement('div');
      item.style.cssText = 'padding:8px 10px;border:1px solid var(--border);border-radius:8px;font-size:12px;background:rgba(8,12,20,.65)';
      item.innerHTML = `<span class="pill info">${esc(ev)}</span> <span style="color:var(--text-muted);margin-left:6px">${esc(e.data)}</span>`;
      feed.prepend(item);
      loadAll().catch(() => {});
    });
  }
  sseSource.onerror = () => {
    statusEl.className = 'pill warn';
    statusEl.textContent = 'SSE Reconnecting…';
  };
}

function populateSelects() {
  const tenantOpts = cache.tenants.map((t) => `<option value="${esc(t.id)}">${esc(t.name)} (${esc(t.slug)})</option>`).join('');
  ['polTenant', 'tupTenant', 'impTenant'].forEach((id) => {
    const el = document.getElementById(id);
    if (el) el.innerHTML = tenantOpts;
  });
  const kTenant = document.getElementById('kTenant');
  if (kTenant) kTenant.innerHTML = `<option value="">Global (All Tenants)</option>${tenantOpts}`;

  const connEl = document.getElementById('simConnSelect');
  if (connEl) {
    connEl.innerHTML = cache.connections
      .map((c) => `<option value="${esc(c.id)}">${esc(c.name)} [${esc(c.protocol.toUpperCase())}]</option>`)
      .join('');
  }
  syncUserSelects();
}

function syncUserSelects() {
  const polTid = document.getElementById('polTenant')?.value;
  const impTid = document.getElementById('impTenant')?.value;
  const renderUsers = (tid) =>
    cache.users
      .filter((u) => !tid || u.tenantId === tid)
      .map((u) => `<option value="${esc(u.id)}">${esc(u.email)} (${esc((u.roles || []).join(', '))})</option>`)
      .join('');
  if (document.getElementById('polUser')) document.getElementById('polUser').innerHTML = renderUsers(polTid);
  if (document.getElementById('impUser')) document.getElementById('impUser').innerHTML = renderUsers(impTid);
}

async function loadAll() {
  const [overview, tData, cData, uData, gData, sData, tupData, impData, kData, whData, aData, jwks] = await Promise.all([
    api('GET', '/api/overview'),
    api('GET', '/api/tenants'),
    api('GET', '/api/sso/connections'),
    api('GET', '/api/users'),
    api('GET', '/api/groups'),
    api('GET', '/api/sessions'),
    api('GET', '/api/policy/tuples'),
    api('GET', '/api/impersonation'),
    api('GET', '/api/keys'),
    api('GET', '/api/webhooks'),
    api('GET', '/api/audit?limit=80'),
    fetch('/.well-known/jwks.json').then((r) => r.json())
  ]);

  cache = {
    tenants: tData.tenants,
    connections: cData.connections,
    users: uData.users,
    groups: gData.groups,
    sessions: sData.sessions,
    tuples: tupData.tuples,
    impersonations: impData.impersonations,
    keys: kData.keys,
    webhooks: whData.webhooks,
    audit: aData.entries
  };

  // KPIs
  const k = overview.kpis;
  const kpis = [
    ['Enterprise Tenants', k.tenants],
    ['SSO Connections', k.ssoConnections],
    ['Active Directory Users', `${k.activeUsers}/${k.totalUsers}`],
    ['Active SSO Sessions', k.activeSessions],
    ['ReBAC Relation Tuples', k.relationTuples],
    ['Active / Pending Imp.', `${k.activeImpersonations} / ${k.pendingImpersonations}`]
  ];
  document.getElementById('kpiGrid').innerHTML = kpis
    .map(([label, val]) => `<div class="card" style="margin:0"><div class="kpi-label">${esc(label)}</div><div class="kpi-val">${esc(val)}</div></div>`)
    .join('');

  document.getElementById('activeKidPill').textContent = `Active KID: ${overview.signingKey.activeKid} (${overview.signingKey.jwksCount} keys)`;
  const cb = document.getElementById('chainBadge');
  cb.className = overview.auditChain.valid ? 'pill ok' : 'pill err';
  cb.textContent = overview.auditChain.valid ? `SHA-256 Chain Intact (${overview.auditChain.totalEntries})` : 'TAMPER DETECTED';

  document.getElementById('overviewAuditBody').innerHTML = overview.recentAudit
    .map((a) => `<tr><td>#${a.seq}</td><td><code>${esc(a.action)}</code></td><td>${esc(a.actor)}</td><td>${esc(a.summary)}</td></tr>`)
    .join('');

  // Tenants table
  const tenantMap = new Map(cache.tenants.map((t) => [t.id, t]));
  document.getElementById('tenantsTableBody').innerHTML = cache.tenants
    .map(
      (t) => `<tr>
      <td><strong>${esc(t.name)}</strong><br><small style="color:var(--text-muted)">${esc(t.id)} &bull; ${esc(t.slug)}</small></td>
      <td>${(t.domains || []).map((d) => `<span class="pill ${d.verified ? 'ok' : 'warn'}">${esc(d.domain)}</span>`).join(' ')}</td>
      <td>${t.enforceSso ? '<span class="pill ok">Enforced</span>' : '<span class="pill warn">Optional</span>'}</td>
      <td><code>${esc(t.impersonationPolicy)}</code></td>
      <td><button class="btn sm secondary" data-portal-tenant="${esc(t.id)}">Open IT Admin Portal</button></td>
    </tr>`
    )
    .join('');

  // Connections
  document.getElementById('connectionsTableBody').innerHTML = cache.connections
    .map(
      (c) => `<tr>
      <td><strong>${esc(c.name)}</strong><br><small style="color:var(--text-muted)">${esc(c.provider)}</small></td>
      <td><span class="pill info">${esc(c.protocol.toUpperCase())}</span></td>
      <td>${esc(tenantMap.get(c.tenantId)?.name || c.tenantId)}</td>
      <td><code>${esc(c.acsUrl || c.callbackUrl || '')}</code></td>
      <td><span class="pill ${c.enabled ? 'ok' : 'err'}">${c.enabled ? 'Active' : 'Disabled'}</span></td>
    </tr>`
    )
    .join('');

  // Users & Groups & Sessions
  document.getElementById('usersTableBody').innerHTML = cache.users
    .map(
      (u) => `<tr>
      <td><strong>${esc(u.email)}</strong><br><small style="color:var(--text-muted)">${esc(u.source)}</small></td>
      <td>${esc(tenantMap.get(u.tenantId)?.slug || u.tenantId)}</td>
      <td><span class="pill ${u.active !== false ? 'ok' : 'err'}">${u.active !== false ? 'ACTIVE' : 'DEPROVISIONED'}</span></td>
      <td>${(u.roles || []).map((r) => `<code>${esc(r)}</code>`).join(' ')}</td>
      <td>${(u.groups || []).map((g) => esc(g)).join(', ')}</td>
    </tr>`
    )
    .join('');

  document.getElementById('groupsTableBody').innerHTML = cache.groups
    .map((g) => `<tr><td><strong>${esc(g.displayName)}</strong></td><td>${esc(tenantMap.get(g.tenantId)?.slug || g.tenantId)}</td><td>${(g.memberIds || []).length}</td></tr>`)
    .join('');

  document.getElementById('sessionsTableBody').innerHTML = cache.sessions
    .slice(0, 15)
    .map(
      (s) => `<tr>
      <td>${esc(s.email)}</td>
      <td><code>${esc(s.authMethod)}</code></td>
      <td><span class="pill ${s.revokedAt ? 'err' : 'ok'}">${s.revokedAt ? 'REVOKED' : 'ACTIVE'}</span></td>
      <td>${s.revokedAt ? '' : `<button class="btn sm danger" data-revoke-session="${esc(s.id)}">Kill</button>`}</td>
    </tr>`
    )
    .join('');

  // Tuples
  document.getElementById('tuplesTableBody').innerHTML = cache.tuples
    .map(
      (t) => `<tr>
      <td>${esc(tenantMap.get(t.tenantId)?.slug || t.tenantId)}</td>
      <td><code>${esc(t.subject)}</code></td>
      <td><span class="pill info">${esc(t.relation)}</span></td>
      <td><code>${esc(t.object)}</code></td>
      <td><button class="btn sm danger" data-del-tuple="${esc(t.id)}">Delete</button></td>
    </tr>`
    )
    .join('');

  // Impersonations
  document.getElementById('impTableBody').innerHTML = cache.impersonations
    .map(
      (i) => `<tr>
      <td><code>${esc(i.ticketRef)}</code></td>
      <td>${esc(i.actorEmail)} &rarr; <strong>${esc(i.targetEmail)}</strong></td>
      <td>${esc(i.reason)}</td>
      <td>${i.readOnly ? 'Read-Only' : 'Read-Write'} / ${i.ttlMinutes}m</td>
      <td><span class="pill ${i.status === 'active' ? 'ok' : i.status === 'pending' ? 'warn' : 'err'}">${esc(i.status.toUpperCase())}</span></td>
      <td style="display:flex;gap:6px">
        ${i.status === 'pending' ? `<button class="btn sm emerald" data-approve-imp="${esc(i.id)}">Approve</button>` : ''}
        ${i.status === 'active' || i.status === 'pending' ? `<button class="btn sm danger" data-revoke-imp="${esc(i.id)}">Kill</button>` : ''}
      </td>
    </tr>`
    )
    .join('');

  // Keys, JWKS, Webhooks
  document.getElementById('jwksBox').textContent = JSON.stringify(jwks, null, 2);
  document.getElementById('keysTableBody').innerHTML = cache.keys
    .map(
      (key) => `<tr>
      <td><strong>${esc(key.name)}</strong></td>
      <td><code>${esc(key.prefix)}…</code></td>
      <td>${(key.scopes || []).map((s) => `<code>${esc(s)}</code>`).join(' ')}</td>
      <td>${esc(key.tenantId || 'Global')}</td>
      <td><span class="pill ${key.revokedAt ? 'err' : 'ok'}">${key.revokedAt ? 'REVOKED' : 'ACTIVE'}</span></td>
      <td>${key.revokedAt ? '' : `<button class="btn sm danger" data-revoke-key="${esc(key.id)}">Revoke</button>`}</td>
    </tr>`
    )
    .join('');

  document.getElementById('webhooksTableBody').innerHTML = cache.webhooks
    .map(
      (w) => `<tr>
      <td><code>${esc(w.url)}</code></td>
      <td>${(w.events || []).join(', ')}</td>
      <td>${w.hasPreviousSecret ? '<span class="pill info">Dual-Secret Active</span>' : 'Single'}</td>
      <td style="display:flex;gap:6px">
        <button class="btn sm secondary" data-rotate-wh="${esc(w.id)}">Rotate Secret</button>
        <button class="btn sm danger" data-del-wh="${esc(w.id)}">Delete</button>
      </td>
    </tr>`
    )
    .join('');

  // Audit
  document.getElementById('auditTableBody').innerHTML = cache.audit
    .map(
      (a) => `<tr>
      <td>#${a.seq}</td>
      <td><small>${esc(a.ts)}</small></td>
      <td><code>${esc(a.category)}</code></td>
      <td><code>${esc(a.action)}</code></td>
      <td>${esc(a.actor)}</td>
      <td>${esc(a.summary)}</td>
      <td><code>${esc(String(a.hash).slice(0, 14))}…</code></td>
    </tr>`
    )
    .join('');

  populateSelects();
}

// Event bindings
document.getElementById('apiKeyInput').value = apiKey;
document.getElementById('connectBtn').onclick = () => {
  apiKey = document.getElementById('apiKeyInput').value.trim() || DEFAULT_KEY;
  localStorage.setItem('tenantgate_api_key', apiKey);
  connectSse();
  loadAll().then(() => toast('Connected to TenantGate API')).catch((e) => toast(e.message));
};
document.getElementById('refreshAllBtn').onclick = () => loadAll().then(() => toast('Dashboard refreshed')).catch((e) => toast(e.message));

document.getElementById('navMenu').addEventListener('click', (e) => {
  const btn = e.target.closest('button[data-view]');
  if (btn) setActiveView(btn.dataset.view);
});

document.getElementById('polTenant').onchange = syncUserSelects;
document.getElementById('impTenant').onchange = syncUserSelects;

document.getElementById('createTenantForm').onsubmit = async (e) => {
  e.preventDefault();
  try {
    await api('POST', '/api/tenants', {
      name: document.getElementById('tName').value,
      domain: document.getElementById('tDomain').value,
      autoVerifyDomain: true,
      enforceSso: true,
      impersonationPolicy: document.getElementById('tImpPolicy').value
    });
    toast('Enterprise tenant created');
    e.target.reset();
    await loadAll();
  } catch (err) {
    toast(err.message);
  }
};

document.getElementById('simSsoForm').onsubmit = async (e) => {
  e.preventDefault();
  try {
    const res = await api('POST', '/api/sso/simulate', {
      connectionId: document.getElementById('simConnSelect').value,
      email: document.getElementById('simEmail').value,
      groups: document.getElementById('simGroups').value
    });
    const out = document.getElementById('simSsoOutput');
    out.style.display = 'block';
    out.textContent = JSON.stringify({ protocol: res.protocol, provisioned: res.provisioned, user: res.user, sessionId: res.session.id, jwtPreview: `${res.token.slice(0, 48)}…` }, null, 2);
    toast(`SSO login verified for ${res.user.email}`);
    await loadAll();
  } catch (err) {
    toast(err.message);
  }
};

document.getElementById('policyCheckForm').onsubmit = async (e) => {
  e.preventDefault();
  try {
    const impMode = document.getElementById('polImpMode').value;
    const context = { authMethod: 'sso', mfaVerified: true };
    if (impMode !== 'none') {
      context.impersonation = { sub: 'support@saas.local', readOnly: impMode === 'readonly' };
    }
    const res = await api('POST', '/api/policy/check', {
      tenantId: document.getElementById('polTenant').value,
      userId: document.getElementById('polUser').value,
      permission: document.getElementById('polPerm').value,
      resource: document.getElementById('polResource').value.trim() || null,
      context
    });
    const out = document.getElementById('policyCheckOutput');
    out.style.display = 'block';
    out.textContent = JSON.stringify(res, null, 2);
  } catch (err) {
    toast(err.message);
  }
};

document.getElementById('addTupleForm').onsubmit = async (e) => {
  e.preventDefault();
  try {
    await api('POST', '/api/policy/tuples', {
      tenantId: document.getElementById('tupTenant').value,
      subject: document.getElementById('tupSubject').value,
      relation: document.getElementById('tupRelation').value,
      object: document.getElementById('tupObject').value
    });
    toast('ReBAC relation tuple added');
    e.target.reset();
    await loadAll();
  } catch (err) {
    toast(err.message);
  }
};

document.getElementById('impRequestForm').onsubmit = async (e) => {
  e.preventDefault();
  try {
    const res = await api('POST', '/api/impersonation/request', {
      tenantId: document.getElementById('impTenant').value,
      targetUserId: document.getElementById('impUser').value,
      actorEmail: document.getElementById('impActor').value,
      ticketRef: document.getElementById('impTicket').value,
      ttlMinutes: Number(document.getElementById('impTtl').value),
      readOnly: document.getElementById('impReadOnly').value === 'true',
      reason: document.getElementById('impReason').value
    });
    const out = document.getElementById('impTokenOutput');
    out.style.display = 'block';
    out.textContent = JSON.stringify(res, null, 2);
    toast(`Impersonation ${res.impersonation.status}`);
    await loadAll();
  } catch (err) {
    toast(err.message);
  }
};

document.getElementById('createKeyForm').onsubmit = async (e) => {
  e.preventDefault();
  try {
    const res = await api('POST', '/api/keys', {
      name: document.getElementById('kName').value,
      scopes: document.getElementById('kScope').value.split(','),
      tenantId: document.getElementById('kTenant').value || null
    });
    const out = document.getElementById('newKeyOutput');
    out.style.display = 'block';
    out.textContent = `SAVE THIS KEY NOW (shown once):\n${res.key}`;
    toast('Scoped API key minted');
    await loadAll();
  } catch (err) {
    toast(err.message);
  }
};

document.getElementById('createWebhookForm').onsubmit = async (e) => {
  e.preventDefault();
  try {
    const res = await api('POST', '/api/webhooks', {
      url: document.getElementById('whUrl').value,
      events: document.getElementById('whEvents').value.split(',').map((s) => s.trim()).filter(Boolean)
    });
    toast(`Webhook registered (secret: ${res.secret.slice(0, 14)}…)`);
    e.target.reset();
    await loadAll();
  } catch (err) {
    toast(err.message);
  }
};

document.getElementById('rotateJwksBtn').onclick = async () => {
  try {
    const res = await api('POST', '/api/jwks/rotate');
    toast(`Rotated Ed25519 JWKS -> ${res.activeKid}`);
    await loadAll();
  } catch (err) {
    toast(err.message);
  }
};

document.getElementById('verifyChainBtn').onclick = async () => {
  const res = await api('GET', '/api/audit/verify');
  const out = document.getElementById('chainVerifyOutput');
  out.style.display = 'block';
  out.textContent = JSON.stringify(res, null, 2);
  toast(res.valid ? 'Audit chain verified 100% intact' : 'CHAIN TAMPER DETECTED!');
};

document.getElementById('exportHtmlBtn').onclick = () => window.open(`/api/exports/compliance.html?apiKey=${encodeURIComponent(apiKey)}`, '_blank');
document.getElementById('exportAuditCsvBtn').onclick = () => window.open(`/api/exports/audit.csv?apiKey=${encodeURIComponent(apiKey)}`, '_blank');
document.getElementById('exportUsersCsvBtn').onclick = () => window.open(`/api/exports/users.csv?apiKey=${encodeURIComponent(apiKey)}`, '_blank');
document.getElementById('exportForensicBtn').onclick = () => window.open(`/api/exports/forensic.json?apiKey=${encodeURIComponent(apiKey)}`, '_blank');

// Delegated table action buttons
document.addEventListener('click', async (e) => {
  try {
    const portalBtn = e.target.closest('[data-portal-tenant]');
    if (portalBtn) {
      const res = await api('POST', `/api/tenants/${portalBtn.dataset.portalTenant}/portal-link`, { ttlSec: 3600 });
      window.open(res.portalUrl, '_blank');
      toast('Opened Zero-Leakage Tenant IT Admin Portal');
      return;
    }
    const revokeSess = e.target.closest('[data-revoke-session]');
    if (revokeSess) {
      await api('POST', `/api/sessions/${revokeSess.dataset.revokeSession}/revoke`);
      toast('Session revoked');
      return loadAll();
    }
    const delTuple = e.target.closest('[data-del-tuple]');
    if (delTuple) {
      await api('DELETE', `/api/policy/tuples/${delTuple.dataset.delTuple}`);
      toast('Tuple removed');
      return loadAll();
    }
    const approveImp = e.target.closest('[data-approve-imp]');
    if (approveImp) {
      const res = await api('POST', `/api/impersonation/${approveImp.dataset.approveImp}/approve`, { approverEmail: 'security.approver@saas.local' });
      const out = document.getElementById('impTokenOutput');
      out.style.display = 'block';
      out.textContent = JSON.stringify(res, null, 2);
      toast('Impersonation approved & JWT minted');
      return loadAll();
    }
    const revokeImp = e.target.closest('[data-revoke-imp]');
    if (revokeImp) {
      await api('POST', `/api/impersonation/${revokeImp.dataset.revokeImp}/revoke`, { reason: 'Killed from Studio UI' });
      toast('Impersonation killed');
      return loadAll();
    }
    const revokeKey = e.target.closest('[data-revoke-key]');
    if (revokeKey) {
      await api('DELETE', `/api/keys/${revokeKey.dataset.revokeKey}`);
      toast('API Key revoked');
      return loadAll();
    }
    const rotateWh = e.target.closest('[data-rotate-wh]');
    if (rotateWh) {
      const res = await api('POST', `/api/webhooks/${rotateWh.dataset.rotateWh}/rotate-secret`);
      toast(`Dual-secret rotated (${res.secret.slice(0, 14)}…)`);
      return loadAll();
    }
    const delWh = e.target.closest('[data-del-wh]');
    if (delWh) {
      await api('DELETE', `/api/webhooks/${delWh.dataset.delWh}`);
      toast('Webhook deleted');
      return loadAll();
    }
  } catch (err) {
    toast(err.message);
  }
});

connectSse();
loadAll().catch((err) => toast(err.message));
