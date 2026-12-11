'use strict';

(function () {
  function el(id) {
    return document.getElementById(id);
  }

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  const params = new URLSearchParams(window.location.search);
  const urlToken = params.get('token');
  if (urlToken) {
    el('portal-token-input').value = urlToken;
  }

  el('btn-portal-unlock').addEventListener('click', async () => {
    const token = el('portal-token-input').value.trim();
    const pin = el('portal-pin-input').value.trim();
    el('portal-status-msg').textContent = 'Verifying DFEP1 token and salted scrypt PIN...';
    try {
      const res = await fetch('/api/portal/auth', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token, pin })
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(`${data.code || res.status}: ${data.error || 'Access denied'}`);
      }
      renderPortal(data.portal);
    } catch (err) {
      el('portal-status-msg').textContent = err.message;
    }
  });

  function renderPortal(portal) {
    el('portal-auth-card').classList.add('hidden');
    el('portal-content').classList.remove('hidden');
    el('portal-heading').textContent = `${portal.environment.name} (${portal.environment.slug})`;
    el('portal-sub').textContent = `${portal.workspaceName} — Audience: ${portal.audienceName} | Offline JWKS: ${portal.jwksUrl}`;

    const kpis = [
      { label: 'Cloud / Tier', val: `${portal.environment.cloudProvider.toUpperCase()} / ${portal.environment.tier}` },
      { label: 'Drift Posture', val: portal.environment.lastDriftStatus || 'unknown' },
      { label: 'Approved Plans', val: `${portal.summary.approvedPlans}/${portal.summary.totalPlans}` },
      { label: 'Open Drifts', val: String(portal.summary.openDrifts) },
      { label: 'Change Freeze', val: portal.environment.changeFreezeActive ? 'FROZEN' : 'OPEN' }
    ];
    el('portal-kpis').innerHTML = kpis
      .map((k) => `<div class="kpi-card"><div class="kpi-label">${esc(k.label)}</div><div class="kpi-value">${esc(k.val)}</div></div>`)
      .join('');

    el('portal-plans-body').innerHTML = (portal.plans || [])
      .map(
        (p) => `<tr>
          <td><code>${esc(p.id)}</code></td>
          <td>${esc(p.branch || '')}</td>
          <td>${esc(p.riskScore)} (${esc(p.grade)})</td>
          <td>${esc(p.status)}</td>
          <td><code>${esc(p.approvalCertificateId || '—')}</code></td>
        </tr>`
      )
      .join('');

    el('portal-drifts-body').innerHTML = (portal.drifts || [])
      .map(
        (d) => `<tr>
          <td><code>${esc(d.id)}</code></td>
          <td>${esc(d.detectedAt)}</td>
          <td>${esc(d.driftScore)}</td>
          <td>${esc(d.status)}</td>
          <td><code>${esc(d.certificateId || '—')}</code></td>
        </tr>`
      )
      .join('');
  }
})();
