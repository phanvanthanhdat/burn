(() => {
  const params = new URLSearchParams(window.location.search);
  const token = params.get('token') || '';
  let pin = '';
  let portalMeta = null;

  const $ = (id) => document.getElementById(id);

  function esc(s) {
    return String(s ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function toast(msg, type = 'info') {
    const el = document.createElement('div');
    el.className = `toast ${type}`;
    el.textContent = msg;
    $('toastArea').appendChild(el);
    setTimeout(() => el.remove(), 3500);
  }

  async function portalFetch(pathname, { method = 'GET', body = undefined } = {}) {
    const headers = { 'X-Portal-Token': token };
    if (pin) headers['X-Portal-Pin'] = pin;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const resp = await fetch(pathname, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      const err = new Error(data.error || `HTTP ${resp.status}`);
      err.code = data.code;
      err.status = resp.status;
      throw err;
    }
    return data;
  }

  async function loadLeads() {
    if (!token) {
      $('portalSub').textContent = 'Missing ?token=... parameter.';
      return;
    }
    try {
      const status = $('portalStatusFilter').value;
      const qs = status ? `?status=${encodeURIComponent(status)}` : '';
      const res = await portalFetch(`/api/portal/leads${qs}`);
      portalMeta = res.portal;
      $('pinCard').style.display = 'none';
      $('leadsCard').style.display = 'block';
      $('portalHeading').textContent = `${portalMeta.formName} — Leads`;
      $('portalSub').textContent = `${portalMeta.clientLabel} · Zero-Leakage Scoped Access · Expires ${new Date(portalMeta.expiresAt).toLocaleString()}`;
      $('btnPortalExport').style.display = portalMeta.canExportCsv ? 'inline-flex' : 'none';

      const rows = (res.leads || [])
        .map((lead) => {
          const dataLines = Object.entries(lead.data || {})
            .map(([k, v]) => `<div><span style="color:#94a3b8">${esc(k)}:</span> <strong>${esc(v)}</strong></div>`)
            .join('');
          const tags = (lead.tags || []).map((t) => `<span class="badge badge-tag">${esc(t)}</span>`).join('');
          const utm = lead.utm?.source ? `<div class="brand-sub">UTM: ${esc(lead.utm.source)} / ${esc(lead.utm.campaign || '-')}</div>` : '';
          const statusCtrl = portalMeta.canUpdateStatus
            ? `<select data-lead-id="${esc(lead.id)}" class="portal-status-select">
                ${['new', 'contacted', 'qualified', 'won', 'lost', 'archived']
                  .map((st) => `<option value="${st}" ${lead.status === st ? 'selected' : ''}>${st}</option>`)
                  .join('')}
               </select>`
            : `<span class="badge badge-${esc(lead.status)}">${esc(lead.status)}</span>`;
          return `<tr>
            <td><div>${new Date(lead.createdAt).toLocaleString()}</div><div class="brand-sub">${esc(lead.id)}</div></td>
            <td>${dataLines}</td>
            <td>${tags}${utm}</td>
            <td>${statusCtrl}</td>
          </tr>`;
        })
        .join('');
      $('portalLeadsBody').innerHTML = rows || '<tr><td colspan="4">No clean leads yet.</td></tr>';

      document.querySelectorAll('.portal-status-select').forEach((sel) => {
        sel.addEventListener('change', async (e) => {
          const leadId = e.target.dataset.leadId;
          try {
            await portalFetch(`/api/portal/leads/${encodeURIComponent(leadId)}/status`, {
              method: 'POST',
              body: { status: e.target.value }
            });
            toast(`Lead ${leadId} updated to ${e.target.value}`, 'success');
          } catch (err) {
            toast(err.message, 'error');
          }
        });
      });
    } catch (err) {
      if (err.code === 'PORTAL_PIN_REQUIRED') {
        $('pinCard').style.display = 'block';
        $('leadsCard').style.display = 'none';
        $('portalSub').textContent = 'Protected by salted scrypt PIN.';
      } else {
        $('portalSub').textContent = `Portal Error: ${err.message}`;
        toast(err.message, 'error');
      }
    }
  }

  $('btnUnlockPortal').addEventListener('click', async () => {
    const candidate = $('pinInput').value.trim();
    $('pinError').textContent = '';
    try {
      await portalFetch('/api/portal/unlock', { method: 'POST', body: { pin: candidate } });
      pin = candidate;
      toast('Portal unlocked', 'success');
      await loadLeads();
    } catch (err) {
      $('pinError').textContent = err.message;
    }
  });

  $('portalStatusFilter').addEventListener('change', loadLeads);

  $('btnPortalExport').addEventListener('click', async () => {
    try {
      const headers = { 'X-Portal-Token': token };
      if (pin) headers['X-Portal-Pin'] = pin;
      const resp = await fetch('/api/portal/export.csv', { headers });
      if (!resp.ok) throw new Error('Export failed');
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'formvault-client-leads.csv';
      a.click();
      URL.revokeObjectURL(url);
      toast('Excel-ready UTF-8 BOM CSV downloaded', 'success');
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  loadLeads();
})();
