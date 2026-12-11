(() => {
  const params = new URLSearchParams(window.location.search);
  const portalToken = params.get('token') || '';
  let unlockToken = '';

  function esc(v) {
    return String(v ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }

  function money(cents, currency = 'USD') {
    return `${currency} ${(Number(cents || 0) / 100).toFixed(2)}`;
  }

  async function portalApi(path, opts = {}) {
    const headers = { 'X-Portal-Token': portalToken, ...(opts.headers || {}) };
    if (unlockToken) headers['X-Portal-Unlock'] = unlockToken;
    if (opts.body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(path, {
      method: opts.method || 'GET',
      headers,
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined
    });
    const data = await res.json().catch(() => ({}));
    return { ok: res.ok, status: res.status, data };
  }

  async function loadPortal() {
    if (!portalToken) {
      document.getElementById('portalLockCard').classList.remove('hidden');
      document.getElementById('portalLockError').textContent = 'Missing ?token= parameter in portal link.';
      return;
    }

    const summaryRes = await portalApi('/api/portal/summary');
    if (summaryRes.status === 403 && summaryRes.data.code === 'PIN_REQUIRED') {
      document.getElementById('portalLockCard').classList.remove('hidden');
      document.getElementById('portalContent').classList.add('hidden');
      if (summaryRes.data.workspace?.clientName) {
        document.getElementById('lockClientName').textContent = summaryRes.data.workspace.clientName;
      }
      return;
    }
    if (!summaryRes.ok) {
      document.getElementById('portalLockCard').classList.remove('hidden');
      document.getElementById('portalLockError').textContent = summaryRes.data.error || 'Access denied';
      return;
    }

    document.getElementById('portalLockCard').classList.add('hidden');
    document.getElementById('portalContent').classList.remove('hidden');

    const { workspace, analytics } = summaryRes.data;
    const linksRes = await portalApi('/api/portal/links');
    const links = linksRes.data.links || [];
    const t = analytics.totals;

    document.getElementById('portalTitle').textContent = `${workspace.clientName} — Attribution Report`;
    document.getElementById('portalSubtitle').textContent = `Workspace: ${workspace.name} • Domain: ${workspace.defaultDomain}`;

    document.getElementById('portalKpis').innerHTML = `
      <div class="kpi"><div class="kpi-label">Human Clicks</div><div class="kpi-value">${t.humanClicks}</div><div class="kpi-sub">${t.uniqueVisitors} unique visitors</div></div>
      <div class="kpi"><div class="kpi-label">QR Code Scans</div><div class="kpi-value">${t.qrScans}</div><div class="kpi-sub">${t.botClicksFiltered} bots filtered</div></div>
      <div class="kpi"><div class="kpi-label">Conversions</div><div class="kpi-value">${t.conversions}</div><div class="kpi-sub">${t.conversionRatePct}% CVR</div></div>
      <div class="kpi"><div class="kpi-label">Attributed Revenue</div><div class="kpi-value">${esc(money(t.revenueCents, workspace.currency))}</div></div>
    `;

    document.getElementById('portalLinksBody').innerHTML = links.map((l) => `
      <tr>
        <td><strong>${esc(l.domain)}/${esc(l.slug)}</strong><br/><span class="muted">${esc(l.title)}</span></td>
        <td>${esc(l.campaign)}</td>
        <td>${l.stats?.humanClicks || 0}</td>
        <td>${l.stats?.qrScans || 0}</td>
        <td>${l.stats?.conversions || 0}</td>
        <td>${esc(money(l.stats?.revenueCents || 0, workspace.currency))}</td>
        <td><a href="/qr/${encodeURIComponent(l.slug)}.svg" target="_blank" style="color:#a5b4fc">SVG QR</a></td>
      </tr>`).join('') || '<tr><td colspan="7" class="muted">No links yet</td></tr>';
  }

  document.getElementById('portalPinForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const pin = document.getElementById('portalPinInput').value.trim();
    const res = await portalApi('/api/portal/unlock', { method: 'POST', body: { pin } });
    if (!res.ok) {
      document.getElementById('portalLockError').textContent = res.data.error || 'Invalid PIN';
      return;
    }
    unlockToken = res.data.unlockToken;
    document.getElementById('portalLockError').textContent = '';
    loadPortal();
  });

  document.getElementById('portalCsvBtn').addEventListener('click', () => {
    const qs = new URLSearchParams({ token: portalToken });
    if (unlockToken) qs.set('unlock', unlockToken);
    window.open(`/api/portal/export.csv?${qs.toString()}`, '_blank');
  });

  document.getElementById('portalReportBtn').addEventListener('click', () => {
    const qs = new URLSearchParams({ token: portalToken });
    if (unlockToken) qs.set('unlock', unlockToken);
    window.open(`/api/portal/report.html?${qs.toString()}`, '_blank');
  });

  loadPortal();
})();
