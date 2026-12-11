'use strict';

(() => {
  const params = new URLSearchParams(window.location.search);
  const portalState = {
    token: params.get('token') || '',
    pin: '',
    session: null,
    openedAtMs: Date.now()
  };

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
    el.classList.remove('hidden');
    clearTimeout(showToast._t);
    showToast._t = setTimeout(() => el.classList.add('hidden'), 3500);
  }

  async function portalApi(path, opts = {}) {
    const headers = {
      Authorization: `Bearer ${portalState.token}`,
      ...(portalState.pin ? { 'X-Portal-Pin': portalState.pin } : {}),
      ...(opts.body ? { 'Content-Type': 'application/json' } : {})
    };
    const res = await fetch(path, {
      method: opts.method || 'GET',
      headers,
      body: opts.body ? JSON.stringify(opts.body) : undefined
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(data.message || data.error || `HTTP ${res.status}`);
      err.code = data.error;
      throw err;
    }
    return data;
  }

  function renderSession() {
    const s = portalState.session;
    if (!s) return;
    document.getElementById('pinGateCard').classList.add('hidden');
    document.getElementById('portalErrorBox').classList.add('hidden');
    document.getElementById('portalContent').classList.remove('hidden');

    document.getElementById('portalOrgTitle').textContent = `${s.workspaceName} — Staff Policy Sign-Off`;
    document.getElementById('portalEmployeeMeta').textContent =
      `${s.employee.fullName} <${s.employee.email}> · ${s.employee.department}`;

    // Populate waiver policy select
    const seen = new Map();
    for (const a of s.assignments) {
      seen.set(a.policyId, a.policyTitle);
    }
    document.getElementById('portalWaiverPolicySelect').innerHTML = [...seen.entries()]
      .map(([id, title]) => `<option value="${esc(id)}">${esc(title)}</option>`)
      .join('');

    // Render assignments
    document.getElementById('portalAssignmentsList').innerHTML = s.assignments.map((a) => {
      const diffHtml = a.diffFromPrevious
        ? `<details style="margin:8px 0;"><summary class="meta">Changes since v${esc(a.previousVersion)} (+${esc(a.diffFromPrevious.addedCount)} / -${esc(a.diffFromPrevious.removedCount)})</summary>
            <div style="margin-top:6px;">${a.diffFromPrevious.hunks.map((h) => {
              const cls = h.type === 'added' ? 'diff-added' : (h.type === 'removed' ? 'diff-removed' : 'diff-unchanged');
              const pfx = h.type === 'added' ? '+' : (h.type === 'removed' ? '-' : ' ');
              return `<div class="${cls}">${pfx} ${esc(h.line)}</div>`;
            }).join('')}</div></details>`
        : '';

      const quizHtml = a.quiz && a.status !== 'ACKNOWLEDGED'
        ? `<div class="card" style="background:var(--bg);margin:10px 0;">
            <h3>Comprehension Check (Required ${esc(a.quiz.passScorePct)}%)</h3>
            ${a.quiz.questions.map((q) => `<div class="field">
              <label>${esc(q.prompt)}</label>
              <select data-quiz-asg="${esc(a.id)}" data-qid="${esc(q.id)}">
                ${q.options.map((opt, idx) => `<option value="${idx}">${esc(opt)}</option>`).join('')}
              </select>
            </div>`).join('')}
          </div>`
        : '';

      return `<div class="card" style="background:var(--surface-2);">
        <div class="actions-inline" style="justify-content:space-between;">
          <div>
            <strong>${esc(a.policyTitle)}</strong> <span class="badge badge-info">v${esc(a.policyVersion)}</span>
            <div class="meta">Due: ${esc(a.dueAt.slice(0, 10))} · SHA-256: <code>${esc(a.contentSha256.slice(0, 16))}</code></div>
          </div>
          <span class="badge ${a.status === 'ACKNOWLEDGED' ? 'badge-ok' : 'badge-warn'}">${esc(a.status)}</span>
        </div>
        ${diffHtml}
        <div class="code-box" style="margin:10px 0;max-height:220px;overflow-y:auto;">${esc(a.contentMarkdown)}</div>
        ${quizHtml}
        ${a.status !== 'ACKNOWLEDGED'
          ? `<div class="actions-inline">
              <input data-signer-asg="${esc(a.id)}" value="${esc(s.employee.fullName)}" placeholder="Type your full legal name" style="max-width:260px;">
              <button class="btn" data-action="sign-policy" data-id="${esc(a.id)}" data-hash="${esc(a.contentSha256)}">Sign &amp; Issue Ed25519 Receipt</button>
            </div>`
          : `<div class="meta">Signed at ${esc(a.acknowledgedAt)} · Receipt ID: <code>${esc(a.receiptId)}</code></div>`}
      </div>`;
    }).join('') || '<div class="meta">No policy assignments currently pending.</div>';

    document.getElementById('portalReceiptsList').innerHTML = `<table>
      <thead><tr><th>Policy</th><th>Version</th><th>Signed At</th><th>Ed25519 Fingerprint</th></tr></thead>
      <tbody>${s.receipts.map((r) => `<tr>
        <td>${esc(r.policyTitle)}</td>
        <td>v${esc(r.policyVersion)}</td>
        <td>${esc(r.acknowledgedAt.slice(0, 19).replace('T', ' '))}</td>
        <td><code>${esc(r.fingerprint)}</code></td>
      </tr>`).join('') || '<tr><td colspan="4" class="meta">No receipts signed yet.</td></tr>'}</tbody>
    </table>`;

    document.getElementById('portalWaiversList').innerHTML = `<table>
      <thead><tr><th>Policy</th><th>Risk</th><th>Status</th><th>Expires</th></tr></thead>
      <tbody>${s.waivers.map((w) => `<tr>
        <td>${esc(w.policyTitle)}</td>
        <td>${esc(w.riskLevel)}</td>
        <td><span class="badge">${esc(w.status)}</span></td>
        <td>${esc((w.expiresAt || '').slice(0, 10))}</td>
      </tr>`).join('') || '<tr><td colspan="4" class="meta">No personal waiver requests.</td></tr>'}</tbody>
    </table>`;
  }

  async function loadPortal() {
    if (!portalState.token) {
      document.getElementById('portalErrorBox').classList.remove('hidden');
      document.getElementById('portalErrorText').textContent = 'Missing ?token= parameter. Request a signed PFSP1 link from Compliance/HR.';
      return;
    }
    try {
      portalState.session = await portalApi('/api/portal/session');
      renderSession();
    } catch (err) {
      if (err.code === 'PIN_REQUIRED' || err.code === 'INVALID_PIN') {
        document.getElementById('pinGateCard').classList.remove('hidden');
        if (err.code === 'INVALID_PIN') showToast('Incorrect PIN. Please retry.');
      } else {
        document.getElementById('portalErrorBox').classList.remove('hidden');
        document.getElementById('portalErrorText').textContent = err.message;
      }
    }
  }

  document.getElementById('pinUnlockForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    portalState.pin = document.getElementById('portalPinInput').value.trim();
    await loadPortal();
  });

  document.addEventListener('click', async (e) => {
    const btn = e.target.closest('button[data-action="sign-policy"]');
    if (!btn) return;
    const id = btn.dataset.id;
    const hash = btn.dataset.hash;
    const signerInput = document.querySelector(`input[data-signer-asg="${CSS.escape(id)}"]`);
    const quizSelects = document.querySelectorAll(`select[data-quiz-asg="${CSS.escape(id)}"]`);
    const quizAnswers = {};
    quizSelects.forEach((sel) => {
      quizAnswers[sel.dataset.qid] = Number(sel.value);
    });
    const readSeconds = Math.max(15, Math.floor((Date.now() - portalState.openedAtMs) / 1000));
    try {
      const res = await portalApi(`/api/portal/assignments/${encodeURIComponent(id)}/acknowledge`, {
        method: 'POST',
        body: {
          signerName: signerInput ? signerInput.value.trim() : '',
          contentSha256: hash,
          readSeconds,
          quizAnswers
        }
      });
      showToast(`Signed! PFPA1 Receipt: ${res.receipt.fingerprint}`);
      await loadPortal();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('portalWaiverForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await portalApi('/api/portal/waivers', {
        method: 'POST',
        body: {
          policyId: fd.get('policyId'),
          riskLevel: fd.get('riskLevel'),
          justification: fd.get('justification'),
          compensatingControls: String(fd.get('compensatingControls') || '').split(';').map((s) => s.trim()).filter(Boolean)
        }
      });
      e.target.reset();
      showToast('Exception waiver submitted for review');
      await loadPortal();
    } catch (err) {
      showToast(err.message);
    }
  });

  loadPortal();
})();
