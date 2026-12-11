let activePortalKey = '';

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function showToast(msg) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.style.display = 'block';
  clearTimeout(window.__portalToast);
  window.__portalToast = setTimeout(() => {
    el.style.display = 'none';
  }, 3500);
}

async function lookupLicense(key) {
  const res = await fetch('/api/portal/lookup', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ licenseKey: key })
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.message || 'Lookup failed');
  activePortalKey = key;
  renderPortal(data);
}

function renderPortal(data) {
  const lic = data.license;
  const container = document.getElementById('portalResult');
  container.style.display = 'block';

  const entRows = Object.entries(lic.entitlements || {})
    .map(
      ([k, v]) =>
        `<tr><td><code>${escapeHtml(k)}</code></td><td><strong>${escapeHtml(String(v))}</strong></td></tr>`
    )
    .join('');

  const machineRows =
    (lic.machines || []).length > 0
      ? lic.machines
          .map(
            (m) => `<tr>
              <td>${escapeHtml(m.machineName)}</td>
              <td><code>${escapeHtml(m.fingerprint)}</code></td>
              <td>${escapeHtml(m.platform)}</td>
              <td>${escapeHtml(m.lastHeartbeatAt)}</td>
              <td><button class="btn btn-danger btn-sm" onclick="portalDeactivate('${escapeHtml(m.id)}')">Release Seat</button></td>
            </tr>`
          )
          .join('')
      : '<tr><td colspan="5" style="color:var(--muted)">No machines currently activated.</td></tr>';

  const statusClass = lic.status === 'active' ? 'badge-active' : lic.status === 'revoked' ? 'badge-revoked' : 'badge-suspended';

  container.innerHTML = `
    <div class="card">
      <div class="page-header" style="margin-bottom:14px">
        <div>
          <h2 style="margin:0">${escapeHtml(lic.product.name)} — ${escapeHtml(lic.policy.name)}</h2>
          <p style="margin:4px 0 0;color:var(--muted)">Licensed to ${escapeHtml(lic.customerName)} · <code>${escapeHtml(lic.maskedKey)}</code></p>
        </div>
        <span class="badge ${statusClass}">${escapeHtml(lic.status)}</span>
      </div>

      <div class="kpi-grid">
        <div class="kpi-card">
          <div class="kpi-label">Seat Usage</div>
          <div class="kpi-value">${lic.activeSeatCount} / ${lic.maxMachines}</div>
          <div class="kpi-sub">Model: ${escapeHtml(lic.policy.model)}</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Expiration</div>
          <div class="kpi-value" style="font-size:16px">${escapeHtml(lic.expiresAt ? lic.expiresAt.slice(0, 10) : 'PERPETUAL')}</div>
          <div class="kpi-sub">${lic.updatesUntil ? `Updates until ${escapeHtml(lic.updatesUntil.slice(0, 10))}` : 'Active coverage'}</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Ed25519 Key ID</div>
          <div class="kpi-value" style="font-size:15px"><code>${escapeHtml(lic.product.kid)}</code></div>
          <div class="kpi-sub">Air-gapped offline ready</div>
        </div>
      </div>

      <div class="actions-row" style="margin-bottom:18px">
        <button class="btn" id="portalDownloadLicBtn">Download Offline .lic Certificate</button>
        <button class="btn btn-secondary" id="portalPrintCertBtn">Open Printable A4 Certificate</button>
      </div>

      <h3>Activated Machine Seats</h3>
      <div class="table-wrap" style="margin-bottom:18px">
        <table>
          <thead><tr><th>Host</th><th>Fingerprint</th><th>Platform</th><th>Last Seen</th><th>Action</th></tr></thead>
          <tbody>${machineRows}</tbody>
        </table>
      </div>

      <h3>Feature Entitlements</h3>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Feature</th><th>Allowance</th></tr></thead>
          <tbody>${entRows}</tbody>
        </table>
      </div>
    </div>
  `;

  document.getElementById('portalDownloadLicBtn').addEventListener('click', async () => {
    try {
      const res = await fetch('/api/portal/download-lic', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ licenseKey: activePortalKey })
      });
      if (!res.ok) {
        const err = await res.json();
        throw new Error(err.message || 'Download failed');
      }
      const text = await res.text();
      const a = document.createElement('a');
      a.href = URL.createObjectURL(new Blob([text], { type: 'application/json' }));
      a.download = `${lic.product.slug}-${lic.id}.lic`;
      a.click();
      showToast('Downloaded Ed25519 offline .lic file');
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('portalPrintCertBtn').addEventListener('click', async () => {
    try {
      const res = await fetch('/api/portal/certificate-html', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ licenseKey: activePortalKey })
      });
      const html = await res.text();
      const win = window.open('', '_blank');
      if (win) {
        win.document.write(html);
        win.document.close();
      }
    } catch (err) {
      showToast(err.message);
    }
  });
}

window.portalDeactivate = async (machineId) => {
  try {
    const res = await fetch('/api/portal/deactivate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ licenseKey: activePortalKey, machineId })
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.message || 'Deactivation failed');
    showToast('Machine seat released — ready to activate a new device');
    await lookupLicense(activePortalKey);
  } catch (err) {
    showToast(err.message);
  }
};

document.getElementById('portalLookupForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    await lookupLicense(document.getElementById('portalKeyInput').value.trim());
  } catch (err) {
    showToast(err.message);
  }
});
