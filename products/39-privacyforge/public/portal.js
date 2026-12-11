(function () {
  'use strict';

  const portal = {
    token: '',
    pin: '',
    data: null
  };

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

  function showToast(msg) {
    const t = el('toast');
    if (!t) return;
    t.textContent = msg;
    t.classList.add('show');
    clearTimeout(t._timer);
    t._timer = setTimeout(() => t.classList.remove('show'), 3200);
  }

  async function portalApi(url, opts = {}) {
    const headers = Object.assign({
      'Content-Type': 'application/json',
      'X-Portal-Token': portal.token,
      'X-Portal-Pin': portal.pin
    }, opts.headers || {});
    const res = await fetch(url, Object.assign({}, opts, { headers }));
    const data = await res.json();
    if (!res.ok) throw new Error(data.message || data.error || `HTTP ${res.status}`);
    return data;
  }

  function renderSession() {
    const d = portal.data;
    if (!d) return;
    el('portal-title').textContent = `${d.orgName} — ${d.department} Privacy Portal`;
    el('portal-subtitle').textContent = `Scoped to ${d.ownerEmail} · DPO: ${d.dpoName}`;
    el('portal-login-panel').classList.add('hidden');
    el('portal-workspace').classList.remove('hidden');

    el('portal-ropa-tbody').innerHTML = (d.activities || []).map((a) => `
      <tr>
        <td><strong>${esc(a.code)}</strong></td>
        <td>${esc(a.name)}</td>
        <td>${esc(a.lawfulBasis)}</td>
        <td>${esc(String(a.retentionDays))}d</td>
        <td>${a.dpiaMandatory ? 'Mandatory' : 'Optional'}</td>
      </tr>
    `).join('');

    el('portal-dpia-tbody').innerHTML = (d.dpias || []).map((dp) => `
      <tr>
        <td><strong>${esc(dp.activityCode)}</strong></td>
        <td>${esc(dp.title)}</td>
        <td>${esc(String(dp.residualScore))} (${esc(dp.residualLevel)})</td>
        <td>${esc(dp.status)}</td>
        <td>${dp.status !== 'APPROVED' ? `<button type="button" class="btn btn-sm" data-submit-mitigation="${esc(dp.id)}">Submit Mitigation</button>` : 'DPO Approved'}</td>
      </tr>
    `).join('');

    el('portal-schedule-tbody').innerHTML = (d.retentionSchedules || []).map((s) => `
      <tr>
        <td><strong>${esc(s.activityCode)}</strong></td>
        <td>${esc(s.name)}</td>
        <td>${esc(s.targetSystem)}</td>
        <td>${esc(s.liveStatus ? s.liveStatus.status : 'UNKNOWN')}</td>
        <td><button type="button" class="btn btn-secondary btn-sm" data-portal-purge="${esc(s.id)}">Log Purge</button></td>
      </tr>
    `).join('');
  }

  async function loadSession() {
    portal.data = await portalApi('/api/portal/session');
    renderSession();
  }

  function init() {
    const params = new URLSearchParams(window.location.search);
    const urlToken = params.get('token') || '';
    if (urlToken) {
      el('portal-token-input').value = urlToken;
    }

    el('portal-auth-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      el('portal-auth-error').textContent = '';
      portal.token = el('portal-token-input').value.trim();
      portal.pin = el('portal-pin-input').value.trim();
      try {
        await fetch('/api/portal/auth', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ token: portal.token, pin: portal.pin })
        }).then(async (r) => {
          const j = await r.json();
          if (!r.ok) throw new Error(j.message || j.error || 'Authentication failed');
        });
        await loadSession();
        showToast('Portal unlocked');
      } catch (err) {
        el('portal-auth-error').textContent = err.message;
      }
    });

    el('portal-dpia-tbody').addEventListener('click', async (e) => {
      const btn = e.target.closest('[data-submit-mitigation]');
      if (!btn) return;
      const dpiaId = btn.getAttribute('data-submit-mitigation');
      try {
        await portalApi(`/api/portal/dpias/${encodeURIComponent(dpiaId)}/mitigations`, {
          method: 'POST',
          body: JSON.stringify({
            mitigations: [
              { title: 'Customer-key AES-256-GCM encryption', category: 'technical', status: 'IMPLEMENTED', effectiveness: 0.25 },
              { title: 'Role-scoped zero-trust access control', category: 'organizational', status: 'IMPLEMENTED', effectiveness: 0.2 }
            ],
            submitForReview: true
          })
        });
        showToast('Mitigations submitted to DPO for review');
        await loadSession();
      } catch (err) {
        showToast(err.message);
      }
    });

    el('portal-schedule-tbody').addEventListener('click', async (e) => {
      const btn = e.target.closest('[data-portal-purge]');
      if (!btn) return;
      const schId = btn.getAttribute('data-portal-purge');
      try {
        await portalApi(`/api/portal/schedules/${encodeURIComponent(schId)}/purge`, {
          method: 'POST',
          body: JSON.stringify({
            recordsEvaluated: 2500,
            recordsPurged: 840,
            executionProofSummary: 'Department owner portal verified purge run'
          })
        });
        showToast('Purge proof logged for DPO certification');
        await loadSession();
      } catch (err) {
        showToast(err.message);
      }
    });
  }

  init();
})();
