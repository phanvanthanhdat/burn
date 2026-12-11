'use strict';

(function () {
  const ctx = { token: '', pin: '', data: null };
  const $ = (id) => document.getElementById(id);

  function showToast(msg, isError = false) {
    const el = $('toast');
    el.textContent = msg;
    el.className = isError ? 'toast show error' : 'toast show';
    clearTimeout(el._timer);
    el._timer = setTimeout(() => { el.className = 'toast'; }, 3500);
  }

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  async function portalApi(method, path, body = null) {
    const headers = {
      'X-Portal-Token': ctx.token,
      'X-Portal-Pin': ctx.pin
    };
    if (body !== null) headers['Content-Type'] = 'application/json';
    const res = await fetch(path, {
      method,
      headers,
      body: body !== null ? JSON.stringify(body) : undefined
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.message || data.error || `HTTP ${res.status}`);
    return data;
  }

  function render() {
    const d = ctx.data;
    if (!d) return;
    $('portal-title').textContent = `${d.org.name} — ${d.engagement.name}`;
    $('portal-sub').textContent = `Pentester: ${d.pentesterEmail} | Vendor: ${d.engagement.vendorName} | Status: ${d.engagement.status}`;
    $('pin-gate-card').classList.add('hidden');
    $('portal-workspace').classList.remove('hidden');

    const assetSel = $('pf-asset');
    assetSel.innerHTML = '';
    for (const a of d.assets || []) {
      const opt = document.createElement('option');
      opt.value = a.id;
      opt.textContent = `${a.name} (${a.exposure})`;
      assetSel.appendChild(opt);
    }

    const retestSel = $('pr-finding');
    retestSel.innerHTML = '';
    const readyList = (d.findings || []).filter((f) => f.status === 'ready_for_retest');
    for (const f of readyList) {
      const opt = document.createElement('option');
      opt.value = f.id;
      opt.textContent = `${f.refCode} — ${f.title}`;
      retestSel.appendChild(opt);
    }
    if (readyList.length === 0) {
      const opt = document.createElement('option');
      opt.value = '';
      opt.textContent = 'No findings currently awaiting retest';
      retestSel.appendChild(opt);
    }

    $('portal-findings-tbody').innerHTML = (d.findings || []).map((f) => `
      <tr>
        <td><code>${esc(f.refCode)}</code></td>
        <td><strong>${esc(f.title)}</strong><div class="muted">${esc(f.endpoint || f.filePath || '')}</div></td>
        <td><span class="pill sev-${esc(f.effectiveSeverity || f.severity)}">${esc(f.effectiveSeverity || f.severity)}</span></td>
        <td><code>${esc(f.status)}</code></td>
        <td><code>${esc(f.fixCommitSha || '—')}</code></td>
        <td>${esc(f.slaDueAt ? f.slaDueAt.slice(0, 10) : '—')}</td>
      </tr>
    `).join('') || '<tr><td colspan="6" class="muted">No findings in this engagement yet.</td></tr>';
  }

  async function loadEngagement() {
    ctx.data = await portalApi('GET', '/api/portal/engagement');
    render();
  }

  function init() {
    const params = new URLSearchParams(window.location.search);
    if (params.get('token')) $('portal-token').value = params.get('token');

    $('portal-auth-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      ctx.token = $('portal-token').value.trim();
      ctx.pin = $('portal-pin').value.trim();
      try {
        await loadEngagement();
        showToast('Engagement portal unlocked');
      } catch (err) {
        $('portal-error').textContent = `Access denied: ${err.message}`;
        showToast(err.message, true);
      }
    });

    $('portal-finding-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await portalApi('POST', '/api/portal/findings', {
          assetId: $('pf-asset').value,
          title: $('pf-title').value,
          cvssVector: $('pf-cvss').value,
          cweId: $('pf-cwe').value || null,
          pocPayload: $('pf-poc').value.trim() || undefined
        });
        $('pf-title').value = '';
        $('pf-poc').value = '';
        showToast('Finding submitted to security triage');
        await loadEngagement();
      } catch (err) { showToast(err.message, true); }
    });

    $('portal-retest-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const findingId = $('pr-finding').value;
      if (!findingId) {
        showToast('No finding is ready for retest', true);
        return;
      }
      try {
        const res = await portalApi('POST', `/api/portal/findings/${encodeURIComponent(findingId)}/retest`, {
          outcome: $('pr-outcome').value,
          notes: $('pr-notes').value
        });
        $('portal-cert-out').textContent = JSON.stringify(res.certificate || res.retest, null, 2);
        $('pr-notes').value = '';
        showToast(res.certificate ? `Retest PASSED! VFRR1 ${res.certificate.fingerprint}` : 'Retest verdict recorded');
        await loadEngagement();
      } catch (err) { showToast(err.message, true); }
    });
  }

  init();
})();
