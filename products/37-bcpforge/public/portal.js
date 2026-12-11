'use strict';

(() => {
  const params = new URLSearchParams(window.location.search);
  const token = params.get('token') || '';
  let activePin = '';

  function el(id) { return document.getElementById(id); }

  function esc(value) {
    return String(value ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function showToast(msg) {
    const t = el('toast');
    t.textContent = msg;
    t.classList.add('show');
    clearTimeout(t._timer);
    t._timer = setTimeout(() => t.classList.remove('show'), 3200);
  }

  async function portalApi(path, options = {}) {
    const headers = {
      Authorization: `Bearer ${token}`,
      ...(activePin ? { 'X-Portal-Pin': activePin } : {}),
      ...(options.body ? { 'Content-Type': 'application/json' } : {})
    };
    const res = await fetch(path, {
      method: options.method || 'GET',
      headers,
      body: options.body ? JSON.stringify(options.body) : undefined
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.message || data.error || `HTTP ${res.status}`);
    return data;
  }

  function renderSession(data) {
    el('pin-card').style.display = 'none';
    el('portal-error').style.display = 'none';
    el('drill-panel').style.display = 'block';
    const d = data.drill;
    el('portal-org').textContent = `${data.organization} — ${d.title}`;
    el('portal-sub').textContent = `Signed in as ${data.session.participantEmail} | Service: ${d.serviceName} (${d.primaryRegion || ''} -> ${d.failoverRegion || ''})`;

    el('portal-kpis').innerHTML = [
      { label: 'Drill Status', val: d.status },
      { label: 'Target RTO', val: `${d.targetRtoMinutes} min` },
      { label: 'Target RPO', val: `${d.targetRpoMinutes} min` },
      { label: 'Steps Completed', val: `${d.stepLogs.filter((s) => s.status === 'COMPLETED').length}/${d.stepLogs.length}` }
    ].map((k) => `<div class="card"><div class="kpi-label">${esc(k.label)}</div><div class="kpi-value">${esc(k.val)}</div></div>`).join('');

    el('portal-steps-tbody').innerHTML = d.stepLogs.map((st) => `
      <tr>
        <td class="mono">${esc(st.order)}</td>
        <td><strong>${esc(st.title)}</strong><br><small class="muted">${esc(st.verificationCheck || '')}</small></td>
        <td>${esc(st.role)}</td>
        <td class="mono">${esc(st.expectedMinutes)}m</td>
        <td><span class="badge badge-info">${esc(st.status)}</span></td>
        <td>
          ${d.status === 'IN_PROGRESS' ? `<button type="button" class="btn btn-sm" data-step="${esc(st.stepId)}">Mark Complete</button>` : '<span class="muted">Locked</span>'}
        </td>
      </tr>
    `).join('');
  }

  async function init() {
    if (!token) {
      el('portal-error').style.display = 'block';
      el('portal-error-msg').textContent = 'Missing ?token= parameter in portal link.';
      return;
    }
    try {
      const data = await portalApi('/api/portal/session');
      if (data.pinRequired) {
        el('portal-org').textContent = `${data.organization} — ${data.drillTitle}`;
        el('pin-card').style.display = 'block';
        return;
      }
      renderSession(data);
    } catch (err) {
      el('portal-error').style.display = 'block';
      el('portal-error-msg').textContent = err.message;
    }
  }

  el('form-pin').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const pin = el('pin-input').value.trim();
      const data = await portalApi('/api/portal/unlock', { method: 'POST', body: { pin } });
      activePin = pin;
      renderSession(data);
      showToast('Session unlocked');
    } catch (err) {
      showToast(err.message);
    }
  });

  el('form-checkin').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const data = await portalApi('/api/portal/checkin', {
        method: 'POST',
        body: { observation: el('obs-input').value, pin: activePin || undefined }
      });
      el('obs-input').value = '';
      renderSession(data);
      showToast('Checked in & observation saved');
    } catch (err) {
      showToast(err.message);
    }
  });

  el('form-portal-action').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const data = await portalApi('/api/portal/actions', {
        method: 'POST',
        body: {
          title: el('pa-title').value,
          severity: el('pa-severity').value,
          pin: activePin || undefined
        }
      });
      ev.target.reset();
      renderSession(data);
      showToast('Remediation finding submitted');
    } catch (err) {
      showToast(err.message);
    }
  });

  document.addEventListener('click', async (ev) => {
    const btn = ev.target.closest('[data-step]');
    if (!btn) return;
    const stepId = btn.getAttribute('data-step');
    try {
      const data = await portalApi(`/api/portal/steps/${encodeURIComponent(stepId)}`, {
        method: 'POST',
        body: { status: 'COMPLETED', notes: 'Completed from Participant Portal', pin: activePin || undefined }
      });
      renderSession(data);
      showToast('Runbook step marked complete');
    } catch (err) {
      showToast(err.message);
    }
  });

  init();
})();
