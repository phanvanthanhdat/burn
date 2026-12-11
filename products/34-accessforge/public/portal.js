'use strict';

(() => {
  const params = new URLSearchParams(window.location.search);
  const tokenInput = document.getElementById('tokenInput');
  const pinInput = document.getElementById('pinInput');
  let activeToken = params.get('token') || '';
  let activePin = '';
  if (activeToken) tokenInput.value = activeToken;

  function esc(v) {
    return String(v ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function showToast(msg, isError = false) {
    const el = document.getElementById('toast');
    el.textContent = msg;
    el.className = isError ? 'toast error' : 'toast';
    el.style.display = 'block';
    clearTimeout(showToast._t);
    showToast._t = setTimeout(() => {
      el.style.display = 'none';
    }, 3800);
  }

  async function postJson(url, body) {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  function renderSession(session) {
    document.getElementById('unlockCard').style.display = 'none';
    document.getElementById('portalWorkspace').style.display = 'block';
    document.getElementById('portalTitle').textContent = `${session.workspaceName} — Manager Access Certification`;
    document.getElementById('portalSub').textContent =
      `Campaign: ${session.campaign.name} (${session.campaign.quarter}) · Reviewer: ${session.reviewer.name} (${session.reviewer.email})`;

    document.getElementById('portalKpis').innerHTML = `
      <div class="kpi-card">
        <div class="kpi-label">Assigned To You</div>
        <div class="kpi-val">${esc(session.progress.total)}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Certified</div>
        <div class="kpi-val" style="color:#86efac">${esc(session.progress.decided)}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Remaining Pending</div>
        <div class="kpi-val" style="color:${session.progress.pending > 0 ? '#fcd34d' : '#86efac'}">${esc(session.progress.pending)}</div>
      </div>
    `;

    const rows = (session.items || [])
      .map((item) => {
        const flags = [];
        if (item.orphaned) flags.push('<span class="pill danger">ORPHANED (MUST REVOKE)</span>');
        if (item.dormant) flags.push('<span class="pill warn">DORMANT</span>');
        if ((item.sodConflicts || []).length > 0) flags.push('<span class="pill danger">SOD CONFLICT</span>');
        const statusPill =
          item.decision === 'pending'
            ? '<span class="pill">PENDING</span>'
            : `<span class="pill ${item.decision === 'revoke' ? 'danger' : 'ok'}">${esc(item.decision.toUpperCase())}</span>`;

        const actionBtns =
          session.campaign.status === 'active'
            ? `<div class="actions">
                ${item.orphaned ? '' : `<button type="button" class="btn btn-sm btn-ok" data-p-decide="${esc(item.id)}" data-action="keep">Certify Keep</button>`}
                <button type="button" class="btn btn-sm btn-danger" data-p-decide="${esc(item.id)}" data-action="revoke">Revoke Access</button>
                ${item.orphaned ? '' : `<button type="button" class="btn btn-sm btn-warn" data-p-decide="${esc(item.id)}" data-action="downgrade">Downgrade</button>`}
              </div>`
            : '<span class="muted">Campaign Closed</span>';

        return `<tr>
          <td><strong>${esc(item.userName)}</strong><br><span class="muted">${esc(item.userEmail)} (${esc(item.identityStatus)})</span></td>
          <td>${esc(item.appName)}<br><code>${esc(item.role)}</code></td>
          <td>${esc(item.riskScore)} (${esc(item.riskTier.toUpperCase())})<br>${flags.join(' ')}</td>
          <td>${statusPill}<br><span class="muted">${esc(item.justification || '')}</span></td>
          <td>${actionBtns}</td>
        </tr>`;
      })
      .join('');

    document.getElementById('portalItems').innerHTML = `
      <table>
        <thead><tr><th>Team Member</th><th>Application &amp; Role</th><th>Risk &amp; Alerts</th><th>Decision</th><th>Certify</th></tr></thead>
        <tbody>${rows || '<tr><td colspan="5" class="muted">No items assigned to your account.</td></tr>'}</tbody>
      </table>
    `;

    document.querySelectorAll('[data-p-decide]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const itemId = btn.dataset.pDecide;
        const decision = btn.dataset.action;
        const justification = window.prompt(
          decision === 'keep'
            ? 'Business justification (min 15 chars for high/critical/SoD items):'
            : 'Revocation/downgrade reason:',
          decision === 'keep'
            ? 'Confirmed ongoing least-privilege operational requirement for Q4.'
            : 'Access revoked per quarterly SOC2 CC6.2 review.'
        );
        if (justification === null) return;
        try {
          const updated = await postJson('/api/portal/manager/decide', {
            token: activeToken,
            pin: activePin,
            itemId,
            decision,
            justification
          });
          showToast(`Decision saved: ${decision.toUpperCase()}`);
          renderSession({
            ...session,
            progress: updated.progress,
            items: updated.items
          });
        } catch (err) {
          showToast(err.message, true);
        }
      });
    });
  }

  document.getElementById('unlockForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    activeToken = tokenInput.value.trim();
    activePin = pinInput.value.trim();
    try {
      const session = await postJson('/api/portal/manager/unlock', {
        token: activeToken,
        pin: activePin
      });
      showToast('Manager certification queue unlocked');
      renderSession(session);
    } catch (err) {
      showToast(err.message, true);
    }
  });
})();
