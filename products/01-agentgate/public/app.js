let apiKey = '';

async function api(path, options = {}) {
  const res = await fetch(path, {
    ...options,
    headers: {
      'Content-Type': 'application/json',
      ...(apiKey ? { Authorization: `Bearer ${apiKey}` } : {}),
      ...(options.headers || {})
    }
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.message || `HTTP ${res.status}`);
  return data;
}

function showToast(msg) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.classList.remove('hidden');
  clearTimeout(window.__toastTimer);
  window.__toastTimer = setTimeout(() => el.classList.add('hidden'), 3200);
}

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

async function loadMetrics() {
  const m = await api('/api/v1/metrics');
  document.getElementById('m-pending').textContent = m.pending ?? 0;
  document.getElementById('m-approved').textContent = (m.approved ?? 0) + (m.auto_approved ?? 0);
  document.getElementById('m-rejected').textContent = (m.rejected ?? 0) + (m.auto_rejected ?? 0);
  const auditEl = document.getElementById('m-audit');
  auditEl.textContent = m.audit_valid ? 'VERIFIED' : 'TAMPERED';
  auditEl.className = `metric-value ${m.audit_valid ? 'text-cyan' : 'text-red'}`;
}

async function loadActions() {
  const status = document.getElementById('filter-status').value;
  const search = document.getElementById('filter-search').value.trim();
  const params = new URLSearchParams();
  if (status) params.set('status', status);
  if (search) params.set('search', search);
  const qs = params.toString() ? `?${params.toString()}` : '';
  const data = await api(`/api/v1/actions${qs}`);
  document.getElementById('actions-count').textContent = `${data.count} actions`;

  const container = document.getElementById('actions-list');
  if (!data.actions.length) {
    container.innerHTML = '<div class="item-card"><p class="item-meta">No actions match the current filter.</p></div>';
    return;
  }

  container.innerHTML = data.actions.map((a) => `
    <div class="item-card">
      <div class="item-header">
        <div>
          <div class="item-title">${escapeHtml(a.summary || a.tool_name)}</div>
          <div class="item-meta">
            Agent: <strong>${escapeHtml(a.agent_id)}</strong> &bull;
            Tool: <code>${escapeHtml(a.tool_name)}</code> &bull;
            Risk: <strong>${escapeHtml(a.risk_level || 'medium')}</strong> &bull;
            Policy: ${escapeHtml(a.matched_policy_name || 'Default')}
          </div>
        </div>
        <span class="badge badge-${escapeHtml(a.status)}">${escapeHtml(a.status)}</span>
      </div>
      <div class="payload-box">${escapeHtml(JSON.stringify(a.payload || {}, null, 2))}</div>
      ${a.status === 'PENDING_REVIEW' ? `
        <div class="review-bar">
          <input type="text" id="note-${escapeHtml(a.id)}" placeholder="Optional reviewer note (recorded in audit chain)..." />
          <button class="btn btn-approve" onclick="reviewAction('${escapeHtml(a.id)}', 'approve')">Approve</button>
          <button class="btn btn-reject" onclick="reviewAction('${escapeHtml(a.id)}', 'reject')">Reject</button>
        </div>
      ` : `
        <div class="item-meta" style="margin-top:8px;">
          Reviewed by: <strong>${escapeHtml(a.reviewed_by || 'policy-engine')}</strong>
          ${a.review_note ? ` &mdash; "${escapeHtml(a.review_note)}"` : ''}
        </div>
      `}
    </div>
  `).join('');
}

async function reviewAction(id, decision) {
  try {
    const noteInput = document.getElementById(`note-${id}`);
    const note = noteInput ? noteInput.value.trim() : '';
    await api(`/api/v1/actions/${encodeURIComponent(id)}/${decision}`, {
      method: 'POST',
      body: JSON.stringify({ reviewer: 'ops-reviewer', note })
    });
    showToast(`Action ${id} ${decision === 'approve' ? 'approved' : 'rejected'}.`);
    await refreshAll();
  } catch (err) {
    showToast(`Error: ${err.message}`);
  }
}
window.reviewAction = reviewAction;

async function loadPolicies() {
  const data = await api('/api/v1/policies');
  document.getElementById('policies-count').textContent = `${data.count} policies`;
  const container = document.getElementById('policies-list');
  container.innerHTML = data.policies.map((p) => `
    <div class="item-card">
      <div class="item-header">
        <div>
          <div class="item-title">${escapeHtml(p.name)} <span class="item-meta">(Priority ${p.priority})</span></div>
          <div class="item-meta">${escapeHtml(p.description || '')}</div>
        </div>
        <span class="badge badge-${p.decision === 'AUTO_APPROVE' ? 'AUTO_APPROVED' : p.decision === 'AUTO_REJECT' ? 'AUTO_REJECTED' : 'PENDING'}">${escapeHtml(p.decision)}</span>
      </div>
      <div class="payload-box">${escapeHtml(JSON.stringify(p.conditions, null, 2))}</div>
    </div>
  `).join('');
}

async function loadAudit() {
  const [log, verify] = await Promise.all([
    api('/api/v1/audit?limit=100'),
    api('/api/v1/audit/verify')
  ]);
  document.getElementById('audit-count').textContent = `${log.total} entries`;
  const banner = document.getElementById('audit-banner');
  banner.className = `audit-banner ${verify.valid ? '' : 'invalid'}`;
  banner.textContent = verify.valid
    ? `SHA-256 Hash Chain Verified: ${verify.total_entries} entries intact, zero tampering detected.`
    : `INTEGRITY FAILURE at index ${verify.broken_at_index}: ${verify.error}`;

  const wrap = document.getElementById('audit-list');
  wrap.innerHTML = `
    <table>
      <thead>
        <tr>
          <th>#</th>
          <th>Timestamp</th>
          <th>Event</th>
          <th>Actor</th>
          <th>Target</th>
          <th>Entry Hash</th>
        </tr>
      </thead>
      <tbody>
        ${log.entries.map((e) => `
          <tr>
            <td>${e.index}</td>
            <td>${escapeHtml(e.timestamp)}</td>
            <td><strong>${escapeHtml(e.event_type)}</strong></td>
            <td>${escapeHtml(e.actor)}</td>
            <td><code>${escapeHtml(e.target_id)}</code></td>
            <td class="hash-cell">${escapeHtml((e.hash || '').slice(0, 18))}...</td>
          </tr>
        `).join('')}
      </tbody>
    </table>
  `;
}

async function refreshAll() {
  await Promise.all([loadMetrics(), loadActions(), loadPolicies(), loadAudit()]);
}

async function init() {
  const boot = await api('/api/bootstrap');
  apiKey = boot.demo_api_key;
  document.getElementById('workspace-name').textContent = boot.workspace.name;
  document.getElementById('workspace-plan').textContent = boot.workspace.plan;

  document.querySelectorAll('.tab').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.tab').forEach((t) => t.classList.remove('active'));
      document.querySelectorAll('.panel').forEach((p) => p.classList.remove('active'));
      btn.classList.add('active');
      document.getElementById(`panel-${btn.dataset.tab}`).classList.add('active');
    });
  });

  document.getElementById('filter-status').addEventListener('change', loadActions);
  document.getElementById('filter-search').addEventListener('input', loadActions);
  document.getElementById('btn-refresh').addEventListener('click', refreshAll);

  document.getElementById('btn-simulate').addEventListener('click', async () => {
    const res = await api('/api/v1/simulate', { method: 'POST' });
    showToast(`Simulated: ${res.action.tool_name} -> ${res.action.status}`);
    await refreshAll();
  });

  document.getElementById('btn-verify-audit').addEventListener('click', async () => {
    const verify = await api('/api/v1/audit/verify');
    showToast(verify.valid ? `Audit chain valid (${verify.total_entries} entries)` : `Audit chain BROKEN!`);
    await loadAudit();
  });

  await refreshAll();
}

init().catch((err) => showToast(`Bootstrap failed: ${err.message}`));
