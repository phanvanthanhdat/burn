const state = {
  products: [],
  policies: [],
  licenses: [],
  dashboard: null
};

function getApiKey() {
  return document.getElementById('apiKeyInput').value.trim();
}

function showToast(msg) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.style.display = 'block';
  clearTimeout(window.__toastTimer);
  window.__toastTimer = setTimeout(() => {
    el.style.display = 'none';
  }, 3600);
}

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

async function apiFetch(url, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (url.startsWith('/api/admin') || url === '/metrics') {
    headers['X-API-Key'] = getApiKey();
  }
  if (options.body && typeof options.body === 'object' && !(options.body instanceof FormData)) {
    headers['Content-Type'] = 'application/json';
    options.body = JSON.stringify(options.body);
  }
  const res = await fetch(url, { ...options, headers });
  const ct = res.headers.get('content-type') || '';
  const data = ct.includes('application/json') ? await res.json() : await res.text();
  if (!res.ok) {
    throw new Error((data && data.message) || `Request failed (${res.status})`);
  }
  return data;
}

function switchView(viewName) {
  document.querySelectorAll('.nav-btn').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.view === viewName);
  });
  document.querySelectorAll('.view').forEach((v) => {
    v.classList.toggle('active', v.id === `view-${viewName}`);
  });
}

async function refreshAll() {
  try {
    const [dashboard, prodRes, polRes, licRes, whRes, auditRes] = await Promise.all([
      apiFetch('/api/admin/dashboard'),
      apiFetch('/api/admin/products'),
      apiFetch('/api/admin/policies'),
      apiFetch('/api/admin/licenses'),
      apiFetch('/api/admin/webhooks'),
      apiFetch('/api/admin/audit')
    ]);
    state.dashboard = dashboard;
    state.products = prodRes.products || [];
    state.policies = polRes.policies || [];
    state.licenses = licRes.licenses || [];

    renderOverview(dashboard);
    renderProducts();
    renderLicenses();
    renderWebhooks(whRes.webhooks || []);
    renderAudit(auditRes);
    populateSelects();

    // Auto-seed simulator key if empty
    const simKeyEl = document.getElementById('simKey');
    if (!simKeyEl.value && state.licenses.length > 0) {
      const demo = state.licenses.find((l) => l.demoKey);
      if (demo) simKeyEl.value = demo.demoKey;
    }
  } catch (err) {
    showToast(`Sync error: ${err.message}`);
  }
}

function renderOverview(data) {
  const s = data.summary;
  const mrr = (s.revenue.mrrCents / 100).toFixed(2);
  const arr = (s.revenue.arrCents / 100).toFixed(2);
  const oneTime = (s.revenue.oneTimeRevenueCents / 100).toFixed(2);
  const utilPct = (s.seats.utilizationRatio * 100).toFixed(0);

  document.getElementById('kpiGrid').innerHTML = `
    <div class="kpi-card">
      <div class="kpi-label">Active Licenses</div>
      <div class="kpi-value">${s.counts.active}</div>
      <div class="kpi-sub">${s.counts.total} total · ${s.counts.revoked} revoked</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Machine Seats</div>
      <div class="kpi-value">${s.seats.activeMachines} / ${s.seats.totalCapacity}</div>
      <div class="kpi-sub">${utilPct}% used · ${s.seats.staleFloatingCount} stale floating</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Est. Recurring MRR</div>
      <div class="kpi-value">$${mrr}</div>
      <div class="kpi-sub">ARR $${arr} · One-Time $${oneTime}</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Runtime Validations</div>
      <div class="kpi-value">${s.counters.validationsPassed}</div>
      <div class="kpi-sub">${s.counters.validationsFailed} rejected · ${s.counters.offlineCertsIssued} Ed25519 certs</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Audit Chain Integrity</div>
      <div class="kpi-value" style="color:${s.audit.valid ? '#34d399' : '#f87171'}">${s.audit.valid ? 'VERIFIED' : 'TAMPERED'}</div>
      <div class="kpi-sub">${s.audit.total} SHA-256 linked records</div>
    </div>
  `;

  document.getElementById('overviewAuditBody').innerHTML = (data.recentAudit || [])
    .slice(0, 8)
    .map(
      (a) =>
        `<tr><td>#${a.seq}</td><td><code>${escapeHtml(a.action)}</code></td><td>${escapeHtml(a.resourceId)}</td><td>${escapeHtml(
          a.timestamp.slice(0, 19).replace('T', ' ')
        )}</td></tr>`
    )
    .join('');

  const billingRows = (data.recentBilling || []).slice(0, 8);
  document.getElementById('overviewBillingBody').innerHTML =
    billingRows.length > 0
      ? billingRows
          .map(
            (b) =>
              `<tr><td>${escapeHtml(b.provider)}</td><td><code>${escapeHtml(b.eventType)}</code></td><td><span class="badge badge-info">${escapeHtml(
                b.action
              )}</span></td><td>${escapeHtml(b.customerEmail || '-')}</td></tr>`
          )
          .join('')
      : '<tr><td colspan="4" style="color:var(--muted)">No billing events yet — test in Billing &amp; Webhooks tab.</td></tr>';
}

function renderProducts() {
  const container = document.getElementById('productsList');
  container.innerHTML = state.products
    .map((p) => {
      const pols = state.policies.filter((pol) => pol.productId === p.id);
      const polHtml = pols
        .map(
          (pol) =>
            `<span class="badge badge-info" style="margin-right:6px">${escapeHtml(pol.name)} (${escapeHtml(
              pol.model
            )}, ${pol.maxMachines} seats)</span>`
        )
        .join('');
      return `
        <div class="card" style="background:#0f172a">
          <div class="page-header" style="margin-bottom:8px">
            <div>
              <strong>${escapeHtml(p.name)}</strong> <code>${escapeHtml(p.slug)}</code>
              <span class="badge badge-active">Prefix: ${escapeHtml(p.keyPrefix)}</span>
              <div style="color:var(--muted);font-size:12px;margin-top:2px">${escapeHtml(p.description)}</div>
            </div>
            <button class="btn btn-secondary btn-sm" onclick="rotateKey('${escapeHtml(p.id)}')">Rotate Ed25519 Key</button>
          </div>
          <div style="margin-bottom:8px">${polHtml || '<span style="color:var(--muted);font-size:12px">No policies yet</span>'}</div>
          <div style="font-size:12px;color:var(--muted)">
            Active Key ID: <code>${escapeHtml(p.signingKey.kid)}</code> · Rotated Backup Keys: ${(p.previousKeys || []).length}
          </div>
          <pre>${escapeHtml(p.signingKey.publicKeyPem)}</pre>
        </div>
      `;
    })
    .join('');
}

function renderLicenses() {
  const q = (document.getElementById('licenseSearchInput').value || '').toLowerCase();
  const filtered = state.licenses.filter(
    (l) =>
      !q ||
      l.customerName.toLowerCase().includes(q) ||
      l.customerEmail.toLowerCase().includes(q) ||
      l.maskedKey.toLowerCase().includes(q)
  );

  document.getElementById('licensesTableBody').innerHTML = filtered
    .map((l) => {
      const badgeClass = l.status === 'active' ? 'badge-active' : l.status === 'revoked' ? 'badge-revoked' : 'badge-suspended';
      const activeMachines = (l.machines || []).filter((m) => m.status === 'active');
      const machineHtml = activeMachines
        .map(
          (m) =>
            `<div style="font-size:12px;margin-top:4px">
              <code>${escapeHtml(m.machineName)}</code>
              <button class="btn btn-danger btn-sm" style="padding:2px 6px;margin-left:4px" onclick="forceDeactivate('${escapeHtml(
                l.id
              )}','${escapeHtml(m.id)}')">×</button>
            </div>`
        )
        .join('');
      const demoHint = l.demoKey ? `<div style="font-size:11px;color:#818cf8;margin-top:2px">Demo Key: <code>${escapeHtml(l.demoKey)}</code></div>` : '';

      return `
        <tr>
          <td>
            <div><strong>${escapeHtml(l.customerName)}</strong></div>
            <div style="font-size:12px;color:var(--muted)">${escapeHtml(l.customerEmail)}</div>
            <code>${escapeHtml(l.maskedKey)}</code>
            ${demoHint}
          </td>
          <td>
            <div>${escapeHtml(l.productName)}</div>
            <div style="font-size:12px;color:var(--muted)">${escapeHtml(l.policyName)} (${escapeHtml(l.model)})</div>
          </td>
          <td><span class="badge ${badgeClass}">${escapeHtml(l.status)}</span></td>
          <td>
            <strong>${l.activeSeatCount} / ${l.maxMachines}</strong>
            ${machineHtml}
          </td>
          <td>
            <div class="actions-row">
              <button class="btn btn-secondary btn-sm" onclick="downloadLic('${escapeHtml(l.id)}')">.lic Cert</button>
              <button class="btn btn-secondary btn-sm" onclick="openCertHtml('${escapeHtml(l.id)}')">A4 Cert</button>
              <button class="btn btn-secondary btn-sm" onclick="renewLic('${escapeHtml(l.id)}')">+30d</button>
              ${
                l.status === 'active'
                  ? `<button class="btn btn-danger btn-sm" onclick="revokeLic('${escapeHtml(l.id)}')">Revoke</button>`
                  : `<button class="btn btn-success btn-sm" onclick="reinstateLic('${escapeHtml(l.id)}')">Reinstate</button>`
              }
            </div>
          </td>
        </tr>
      `;
    })
    .join('');
}

function renderWebhooks(webhooks) {
  const tbody = document.getElementById('webhooksTableBody');
  tbody.innerHTML =
    webhooks.length > 0
      ? webhooks
          .map(
            (w) => `<tr>
              <td>${escapeHtml(w.name)}</td>
              <td><code>${escapeHtml(w.url)}</code></td>
              <td><code>${escapeHtml((w.events || []).join(', '))}</code></td>
              <td><button class="btn btn-danger btn-sm" onclick="deleteWebhook('${escapeHtml(w.id)}')">Delete</button></td>
            </tr>`
          )
          .join('')
      : '<tr><td colspan="4" style="color:var(--muted)">No outbound lifecycle webhooks registered.</td></tr>';
}

function renderAudit(data) {
  const v = data.verification;
  document.getElementById('auditBanner').innerHTML = `
    <strong>SHA-256 Chain Status:</strong>
    <span class="badge ${v.valid ? 'badge-active' : 'badge-revoked'}">${v.valid ? 'INTACT' : 'BROKEN'}</span>
    <span style="margin-left:12px;color:var(--muted);font-size:13px">Head Hash: <code>${escapeHtml(v.headHash || '-')}</code> (${v.total} records)</span>
  `;
  document.getElementById('auditTableBody').innerHTML = (data.entries || [])
    .map(
      (e) => `<tr>
        <td>#${e.seq}</td>
        <td>${escapeHtml(e.timestamp)}</td>
        <td><code>${escapeHtml(e.action)}</code></td>
        <td>${escapeHtml(e.actor)}</td>
        <td><code>${escapeHtml(e.resourceId)}</code></td>
        <td><code>${escapeHtml(e.hash.slice(0, 16))}…</code></td>
      </tr>`
    )
    .join('');
}

function populateSelects() {
  const prodOpts = state.products.map((p) => `<option value="${escapeHtml(p.id)}">${escapeHtml(p.name)}</option>`).join('');
  const prodSlugOpts = state.products.map((p) => `<option value="${escapeHtml(p.slug)}">${escapeHtml(p.name)}</option>`).join('');
  document.getElementById('polProductId').innerHTML = prodOpts;
  document.getElementById('licProductId').innerHTML = prodOpts;
  document.getElementById('verProductSlug').innerHTML = prodSlugOpts;
  document.getElementById('stripeProductSlug').innerHTML = prodSlugOpts;
  syncLicensePolicyOptions();
}

function syncLicensePolicyOptions() {
  const pid = document.getElementById('licProductId').value;
  const pols = state.policies.filter((p) => p.productId === pid);
  document.getElementById('licPolicyId').innerHTML = pols
    .map((p) => `<option value="${escapeHtml(p.id)}">${escapeHtml(p.name)} (${escapeHtml(p.model)})</option>`)
    .join('');
}

window.rotateKey = async (productId) => {
  try {
    const res = await apiFetch(`/api/admin/products/${encodeURIComponent(productId)}/rotate-key`, { method: 'POST' });
    showToast(`Rotated Ed25519 key -> ${res.product.signingKey.kid}`);
    await refreshAll();
  } catch (err) {
    showToast(err.message);
  }
};

window.revokeLic = async (id) => {
  try {
    await apiFetch(`/api/admin/licenses/${encodeURIComponent(id)}/revoke`, {
      method: 'POST',
      body: { reason: 'Revoked from Operations Studio' }
    });
    showToast('License revoked');
    await refreshAll();
  } catch (err) {
    showToast(err.message);
  }
};

window.reinstateLic = async (id) => {
  try {
    await apiFetch(`/api/admin/licenses/${encodeURIComponent(id)}/reinstate`, { method: 'POST' });
    showToast('License reinstated');
    await refreshAll();
  } catch (err) {
    showToast(err.message);
  }
};

window.renewLic = async (id) => {
  try {
    await apiFetch(`/api/admin/licenses/${encodeURIComponent(id)}/renew`, { method: 'POST', body: { extendDays: 30 } });
    showToast('Extended license by +30 days');
    await refreshAll();
  } catch (err) {
    showToast(err.message);
  }
};

window.forceDeactivate = async (licId, machineId) => {
  try {
    await apiFetch(`/api/admin/licenses/${encodeURIComponent(licId)}/machines/${encodeURIComponent(machineId)}`, {
      method: 'DELETE'
    });
    showToast('Machine seat released');
    await refreshAll();
  } catch (err) {
    showToast(err.message);
  }
};

window.downloadLic = async (id) => {
  try {
    const res = await apiFetch(`/api/admin/licenses/${encodeURIComponent(id)}/offline-cert`, { method: 'POST', body: {} });
    const blob = new Blob([res.licFileContent], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `license-${id}.lic`;
    a.click();
    showToast('Downloaded signed Ed25519 .lic certificate');
  } catch (err) {
    showToast(err.message);
  }
};

window.openCertHtml = async (id) => {
  try {
    const html = await apiFetch(`/api/admin/licenses/${encodeURIComponent(id)}/certificate.html`);
    const win = window.open('', '_blank');
    if (win) {
      win.document.write(html);
      win.document.close();
    }
  } catch (err) {
    showToast(err.message);
  }
};

window.deleteWebhook = async (id) => {
  try {
    await apiFetch(`/api/admin/webhooks/${encodeURIComponent(id)}`, { method: 'DELETE' });
    showToast('Webhook deleted');
    await refreshAll();
  } catch (err) {
    showToast(err.message);
  }
};

document.querySelectorAll('.nav-btn').forEach((btn) => {
  btn.addEventListener('click', () => switchView(btn.dataset.view));
});
document.getElementById('refreshAllBtn').addEventListener('click', refreshAll);
document.getElementById('jumpIssueBtn').addEventListener('click', () => switchView('licenses'));
document.getElementById('licProductId').addEventListener('change', syncLicensePolicyOptions);
document.getElementById('licenseSearchInput').addEventListener('input', renderLicenses);

document.getElementById('reapLeasesBtn').addEventListener('click', async () => {
  try {
    const res = await apiFetch('/api/admin/leases/reap', { method: 'POST' });
    showToast(`Reaped ${res.reapedCount} stale floating lease(s)`);
    await refreshAll();
  } catch (err) {
    showToast(err.message);
  }
});

document.getElementById('createProductForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    await apiFetch('/api/admin/products', {
      method: 'POST',
      body: {
        name: document.getElementById('prodName').value,
        keyPrefix: document.getElementById('prodPrefix').value,
        description: document.getElementById('prodDesc').value
      }
    });
    e.target.reset();
    showToast('Product & Ed25519 keypair created');
    await refreshAll();
  } catch (err) {
    showToast(err.message);
  }
});

document.getElementById('createPolicyForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const entitlements = JSON.parse(document.getElementById('polEntitlements').value || '{}');
    await apiFetch('/api/admin/policies', {
      method: 'POST',
      body: {
        productId: document.getElementById('polProductId').value,
        name: document.getElementById('polName').value,
        model: document.getElementById('polModel').value,
        maxMachines: Number(document.getElementById('polMaxMachines').value),
        durationDays: Number(document.getElementById('polDurationDays').value),
        priceCents: Math.round(Number(document.getElementById('polPriceUsd').value) * 100),
        entitlements
      }
    });
    showToast('Policy created');
    await refreshAll();
  } catch (err) {
    showToast(err.message);
  }
});

document.getElementById('createLicenseForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const maxVal = document.getElementById('licMaxMachines').value;
    const res = await apiFetch('/api/admin/licenses', {
      method: 'POST',
      body: {
        productId: document.getElementById('licProductId').value,
        policyId: document.getElementById('licPolicyId').value,
        customerName: document.getElementById('licCustomerName').value,
        customerEmail: document.getElementById('licCustomerEmail').value,
        maxMachines: maxVal ? Number(maxVal) : undefined,
        adminNotes: document.getElementById('licNotes').value
      }
    });
    const box = document.getElementById('newlyIssuedBox');
    box.style.display = 'block';
    box.innerHTML = `<div class="card" style="background:#052e16;border-color:#10b981;margin:0">
      <strong>Issued License Key (copy now — stored hashed in vault):</strong>
      <div style="font-size:18px;margin-top:6px"><code>${escapeHtml(res.license.licenseKey)}</code></div>
    </div>`;
    document.getElementById('simKey').value = res.license.licenseKey;
    showToast('New license key issued');
    await refreshAll();
  } catch (err) {
    showToast(err.message);
  }
});

async function runSim(endpoint) {
  const out = document.getElementById('simOutput');
  try {
    const res = await apiFetch(endpoint, {
      method: 'POST',
      body: {
        licenseKey: document.getElementById('simKey').value,
        fingerprint: document.getElementById('simFingerprint').value,
        machineName: document.getElementById('simMachineName').value,
        platform: 'web-simulator',
        appVersion: document.getElementById('simAppVersion').value
      }
    });
    out.textContent = JSON.stringify(res, null, 2);
    if (res.certificate && res.certificate.token) {
      document.getElementById('verCertToken').value = res.certificate.token;
      if (res.license && res.license.product) {
        document.getElementById('verProductSlug').value = res.license.product.slug;
      }
    }
    await refreshAll();
  } catch (err) {
    out.textContent = `ERROR: ${err.message}`;
  }
}

document.getElementById('simActivateBtn').addEventListener('click', () => runSim('/api/v1/activate'));
document.getElementById('simValidateBtn').addEventListener('click', () => runSim('/api/v1/validate'));
document.getElementById('simHeartbeatBtn').addEventListener('click', () => runSim('/api/v1/heartbeat'));
document.getElementById('simDeactivateBtn').addEventListener('click', () => runSim('/api/v1/deactivate'));

document.getElementById('verifyCertBtn').addEventListener('click', async () => {
  const out = document.getElementById('verifyOutput');
  try {
    const res = await apiFetch('/api/v1/verify-offline', {
      method: 'POST',
      body: {
        productSlug: document.getElementById('verProductSlug').value,
        token: document.getElementById('verCertToken').value,
        machineFingerprint: document.getElementById('verFingerprint').value || null
      }
    });
    out.textContent = JSON.stringify(res, null, 2);
  } catch (err) {
    out.textContent = `ERROR: ${err.message}`;
  }
});

document.getElementById('simStripeForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const out = document.getElementById('stripeSimOutput');
  try {
    const res = await apiFetch('/api/admin/billing/simulate-stripe', {
      method: 'POST',
      body: {
        eventType: document.getElementById('stripeEventType').value,
        productSlug: document.getElementById('stripeProductSlug').value,
        customerName: document.getElementById('stripeCustName').value,
        customerEmail: document.getElementById('stripeCustEmail').value,
        billingExternalId: document.getElementById('stripeSubId').value
      }
    });
    out.textContent = JSON.stringify(res, null, 2);
    showToast('Signed Stripe event processed');
    await refreshAll();
  } catch (err) {
    out.textContent = `ERROR: ${err.message}`;
  }
});

document.getElementById('createWebhookForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    await apiFetch('/api/admin/webhooks', {
      method: 'POST',
      body: {
        name: document.getElementById('whName').value,
        url: document.getElementById('whUrl').value,
        events: ['*']
      }
    });
    e.target.reset();
    showToast('Outbound webhook created');
    await refreshAll();
  } catch (err) {
    showToast(err.message);
  }
});

document.getElementById('downloadCsvBtn').addEventListener('click', async () => {
  try {
    const csv = await apiFetch('/api/admin/export/licenses.csv');
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([csv], { type: 'text/csv;charset=utf-8' }));
    a.download = 'licensevault-licenses.csv';
    a.click();
  } catch (err) {
    showToast(err.message);
  }
});

document.getElementById('downloadForensicBtn').addEventListener('click', async () => {
  try {
    const bundle = await apiFetch('/api/admin/export/forensic-bundle.json');
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' }));
    a.download = 'licensevault-forensic-bundle.json';
    a.click();
  } catch (err) {
    showToast(err.message);
  }
});

document.getElementById('viewMetricsBtn').addEventListener('click', async () => {
  try {
    const text = await apiFetch('/metrics');
    const win = window.open('', '_blank');
    if (win) {
      win.document.write(`<pre>${escapeHtml(text)}</pre>`);
      win.document.close();
    }
  } catch (err) {
    showToast(err.message);
  }
});

refreshAll();
