(function () {
  'use strict';

  const params = new URLSearchParams(window.location.search);
  const token = params.get('token') || '';
  let sessionData = null;

  function esc(str) {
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
    clearTimeout(showToast._t);
    showToast._t = setTimeout(() => { el.style.display = 'none'; }, 3500);
  }

  async function portalApi(method, path, body = null) {
    const headers = { 'X-Portal-Token': token, Accept: 'application/json' };
    const init = { method, headers };
    if (body !== null && method !== 'GET') {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(body);
    }
    const res = await fetch(path, init);
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  function renderSession(data) {
    sessionData = data;
    document.getElementById('portal-site-name').textContent = `${data.site.name} — Privacy Portal`;
    document.getElementById('portal-subject-meta').textContent = `Verified Subject: ${data.subjectId} · Domain: ${data.site.domain} · Policy v${data.policy?.version || 1}`;

    const latestCats = data.latestReceipt?.categories || { necessary: true };
    const cats = data.policy?.categories || [];
    document.getElementById('portal-categories').innerHTML = cats.map((c) => {
      const checked = c.required || Boolean(latestCats[c.key]);
      return `
        <label style="display:flex;gap:12px;align-items:flex-start;padding:10px 0;border-bottom:1px solid var(--border);cursor:pointer;">
          <input type="checkbox" data-portal-cat="${esc(c.key)}" ${checked ? 'checked' : ''} ${c.required ? 'disabled' : ''} style="margin-top:3px;">
          <span>
            <strong>${esc(c.name)}</strong> ${c.required ? '<span class="pill ok">Required</span>' : `<span class="pill info">${esc(c.lawfulBasis)}</span>`}
            <br><small style="color:var(--muted);">${esc(c.description)}</small>
          </span>
        </label>
      `;
    }).join('');

    document.getElementById('portal-receipts-tbody').innerHTML = (data.receipts || []).map((r) => `
      <tr>
        <td><code>${esc(r.receiptId)}</code></td>
        <td><span class="pill info">${esc(r.action)}</span></td>
        <td>v${esc(r.policyVersion)} (${esc(r.jurisdiction)})</td>
        <td><small>${esc(r.recordedAt)}</small></td>
        <td><code>${esc(r.signingKeyId)}</code></td>
      </tr>
    `).join('') || '<tr><td colspan="5">No consent receipts recorded yet.</td></tr>';

    document.getElementById('portal-dsars-tbody').innerHTML = (data.dsars || []).map((d) => `
      <tr>
        <td><code>${esc(d.id)}</code></td>
        <td><span class="pill info">${esc(d.type)}</span></td>
        <td><span class="pill ${d.status === 'fulfilled' ? 'ok' : 'warn'}">${esc(d.status)}</span></td>
        <td><small>${esc(d.dueAt)}</small></td>
      </tr>
    `).join('') || '<tr><td colspan="4">No privacy rights requests submitted.</td></tr>';
  }

  async function loadSession() {
    if (!token) {
      document.getElementById('portal-error').style.display = 'block';
      document.getElementById('portal-error').textContent = 'Missing signed portal token in URL (?token=...).';
      return;
    }
    try {
      const data = await portalApi('GET', '/api/portal/session');
      document.getElementById('portal-content').style.display = 'block';
      renderSession(data);
    } catch (err) {
      document.getElementById('portal-error').style.display = 'block';
      document.getElementById('portal-error').textContent = err.message;
    }
  }

  document.getElementById('btn-portal-save').onclick = async () => {
    try {
      const categories = {};
      document.querySelectorAll('[data-portal-cat]').forEach((el) => {
        categories[el.getAttribute('data-portal-cat')] = Boolean(el.checked);
      });
      await portalApi('POST', '/api/portal/consent', { action: 'custom', categories });
      showToast('Updated preferences & issued new Ed25519 receipt');
      loadSession();
    } catch (err) { showToast(err.message); }
  };

  document.getElementById('btn-portal-withdraw').onclick = async () => {
    try {
      await portalApi('POST', '/api/portal/consent', { action: 'withdraw_all' });
      showToast('All optional consent withdrawn & signed receipt recorded');
      loadSession();
    } catch (err) { showToast(err.message); }
  };

  document.getElementById('btn-portal-dsar').onclick = async () => {
    try {
      await portalApi('POST', '/api/portal/dsar', {
        type: document.getElementById('portal-dsar-type').value,
        reason: document.getElementById('portal-dsar-reason').value.trim()
      });
      showToast('Privacy rights request submitted');
      loadSession();
    } catch (err) { showToast(err.message); }
  };

  document.getElementById('btn-portal-download').onclick = async () => {
    try {
      const bundle = await portalApi('GET', '/api/portal/export');
      const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `consentvault-proof-${sessionData?.subjectId || 'subject'}.json`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) { showToast(err.message); }
  };

  loadSession();
})();
