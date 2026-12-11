'use strict';

(() => {
  const params = new URLSearchParams(window.location.search);
  const token = params.get('token') || '';
  let currentPin = '';

  function $(id) { return document.getElementById(id); }

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function renderPortal(data) {
    $('portal-auth-panel').classList.add('hidden');
    $('portal-content').classList.remove('hidden');
    $('portal-error').textContent = '';

    $('portal-partner-title').textContent = `${data.partner.name} — ${data.workspaceName}`;
    $('portal-api-meta').textContent = data.api
      ? `API: ${data.api.name} (${data.api.slug}) | Active Version: ${data.api.activeVersion} | Pinned Version: ${data.partner.pinnedVersion || 'N/A'}`
      : '';

    $('portal-deps-body').innerHTML = (data.deprecations || []).map((d) => `
      <tr>
        <td>
          <code>${esc(d.endpoint)}</code>
          <div class="muted">Successor: <code>${esc(d.successorEndpoint || 'See migration guide')}</code></div>
        </td>
        <td>
          <strong>${esc(d.sunsetDate)}</strong>
          <div class="muted">${esc(d.daysUntilSunset)} days remaining</div>
        </td>
        <td>
          <pre class="code-block">${esc(JSON.stringify(d.rfc8594Headers || {}, null, 2))}</pre>
        </td>
        <td>
          <span class="badge ${d.myMigrationStatus === 'VERIFIED_MIGRATED' ? 'badge-ok' : 'badge-warn'}">${esc(d.myMigrationStatus)}</span>
        </td>
        <td>
          ${d.myMigrationStatus !== 'VERIFIED_MIGRATED'
            ? `<button class="btn btn-sm" data-ack-dep="${esc(d.deprecationId)}">Confirm Migrated</button>`
            : '<span class="muted">Signed Off</span>'}
        </td>
      </tr>
    `).join('') || '<tr><td colspan="5" class="muted">No active endpoint deprecations affecting your integration.</td></tr>';
  }

  async function unlock() {
    if (!token) {
      $('portal-error').textContent = 'Missing ?token= parameter in portal link.';
      return;
    }
    currentPin = $('portal-pin-input').value.trim();
    const res = await fetch(`/api/portal/${encodeURIComponent(token)}/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pin: currentPin })
    });
    const data = await res.json();
    if (!res.ok) {
      $('portal-error').textContent = `${data.code || res.status}: ${data.error || 'Access denied'}`;
      return;
    }
    renderPortal(data);
  }

  $('btn-portal-unlock').addEventListener('click', () => {
    unlock().catch((e) => { $('portal-error').textContent = e.message; });
  });

  $('portal-deps-body').addEventListener('click', async (e) => {
    const depId = e.target.dataset.ackDep;
    if (!depId) return;
    const res = await fetch(`/api/portal/${encodeURIComponent(token)}/acknowledge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        pin: currentPin,
        deprecationId: depId,
        status: 'VERIFIED_MIGRATED',
        notes: 'Confirmed via SchemaForge Partner Migration Portal'
      })
    });
    const data = await res.json();
    if (!res.ok) {
      $('portal-error').textContent = data.error || 'Acknowledgement failed';
      return;
    }
    renderPortal(data.portal);
  });
})();
