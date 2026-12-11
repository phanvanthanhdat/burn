'use strict';

(function () {
  const params = new URLSearchParams(window.location.search);
  const token = params.get('token') || '';
  const mode = params.get('mode') || 'assessment';
  let activePin = '';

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
    setTimeout(() => { el.style.display = 'none'; }, 3500);
  }

  function renderAssessment(asm) {
    document.getElementById('pinGatePanel').style.display = 'none';
    document.getElementById('portalOrg').textContent = `${asm.workspaceName} — Vendor Security Assessment`;
    const container = document.getElementById('portalContent');

    if (asm.status === 'submitted' || asm.status === 'reviewed') {
      container.innerHTML = `
        <div class="panel-head">
          <h3>${esc(asm.title)}</h3>
          <span class="pill pill-${esc(asm.status)}">${esc(asm.status)}</span>
        </div>
        <p style="font-size:13px;color:var(--text-secondary)">
          Submitted by <strong>${esc(asm.submittedBy)}</strong> at ${esc(asm.submittedAt)}.<br>
          Automated Compliance Score: <strong>${asm.scorePercent}%</strong>
        </p>
      `;
      return;
    }

    const qHtml = (asm.questions || []).map((q, idx) => {
      let inputHtml = '';
      if (q.type === 'yes_no') {
        inputHtml = `
          <select name="q_${esc(q.id)}" required>
            <option value="">Select answer...</option>
            <option value="yes">Yes</option>
            <option value="no">No</option>
            <option value="partial">Partial / In Progress</option>
          </select>
        `;
      } else {
        inputHtml = `<textarea name="q_${esc(q.id)}" required placeholder="Provide details..."></textarea>`;
      }
      return `
        <div class="field" style="margin-bottom:14px;padding-bottom:12px;border-bottom:1px solid var(--border);">
          <label><strong>${idx + 1}. [${esc(q.domain)}]</strong> ${esc(q.prompt)}</label>
          ${inputHtml}
        </div>
      `;
    }).join('');

    container.innerHTML = `
      <div class="panel-head">
        <h3>${esc(asm.title)}</h3>
        <span class="pill pill-medium">Due ${esc(asm.dueDate)}</span>
      </div>
      <p style="font-size:12.5px;color:var(--text-secondary);margin-bottom:16px;">
        Vendor: <strong>${esc(asm.vendorName)}</strong> (${esc(asm.vendorDomain)}) &bull; Framework: ${esc(asm.framework)}
      </p>
      <form id="assessmentSubmitForm">
        <div class="field" style="margin-bottom:16px;">
          <label>Respondent Email</label>
          <input name="submittedBy" type="email" required placeholder="security@yourcompany.com">
        </div>
        ${qHtml}
        <button class="btn btn-primary" type="submit">Submit Security Questionnaire</button>
      </form>
    `;

    document.getElementById('assessmentSubmitForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      const answers = {};
      for (const q of asm.questions || []) {
        answers[q.id] = { value: fd.get(`q_${q.id}`) || '' };
      }
      try {
        const res = await fetch('/api/portal/assessment/submit', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            token,
            pin: activePin || undefined,
            submittedBy: fd.get('submittedBy'),
            answers
          })
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Submission failed');
        showToast(`Submitted! Score: ${data.scorePercent}%`);
        renderAssessment(data.assessment);
      } catch (err) {
        showToast(err.message);
      }
    });
  }

  function renderRenewal(contract) {
    document.getElementById('portalOrg').textContent = `${contract.workspaceName} — Renewal Kill-Switch`;
    const usd = ((Number(contract.annualSpendCents) || 0) / 100).toLocaleString('en-US', { style: 'currency', currency: contract.currency || 'USD' });
    const container = document.getElementById('portalContent');
    container.innerHTML = `
      <div class="panel-head">
        <h3>${esc(contract.vendorName)} — ${esc(contract.contractTitle)}</h3>
        <span class="pill pill-${esc(contract.urgency)}">${esc(contract.urgency)}</span>
      </div>
      <div class="kpi-grid">
        <div class="kpi-card"><div class="kpi-label">Annual Spend</div><div class="kpi-value">${esc(usd)}</div></div>
        <div class="kpi-card"><div class="kpi-label">Cancel-By Deadline</div><div class="kpi-value" style="font-size:20px">${esc(contract.cancelByDate || '—')}</div><div class="kpi-sub">${contract.daysUntilCancelDeadline ?? '—'} days left</div></div>
        <div class="kpi-card"><div class="kpi-label">Status</div><div class="kpi-value" style="font-size:18px">${esc(contract.status)}</div></div>
      </div>
      <form id="renewalForm" style="display:flex;flex-direction:column;gap:10px;">
        <div class="field"><label>Your Email</label><input name="decidedBy" type="email" required placeholder="owner@company.com"></div>
        <div class="field"><label>Rationale</label><input name="rationale" required placeholder="Consolidating into primary tool / approved budget"></div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <button class="btn btn-success" type="button" data-dec="renew">Approve Renewal</button>
          <button class="btn btn-primary" type="button" data-dec="renegotiate">Open Renegotiation</button>
          <button class="btn btn-danger" type="button" data-dec="terminate">Trigger Kill-Switch (Send Non-Renewal Notice)</button>
        </div>
      </form>
    `;
    container.querySelectorAll('[data-dec]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const form = document.getElementById('renewalForm');
        const fd = new FormData(form);
        try {
          const res = await fetch('/api/portal/renewal/decide', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              token,
              decision: btn.getAttribute('data-dec'),
              decidedBy: fd.get('decidedBy') || 'owner',
              rationale: fd.get('rationale') || ''
            })
          });
          const data = await res.json();
          if (!res.ok) throw new Error(data.error || 'Decision failed');
          showToast(`Renewal decision recorded: ${data.decision.decision}`);
          renderRenewal(data.contract);
        } catch (err) {
          showToast(err.message);
        }
      });
    });
  }

  async function init() {
    if (!token) {
      document.getElementById('portalContent').innerHTML = '<p style="color:var(--rose)">Missing secure portal token in URL.</p>';
      return;
    }
    if (mode === 'renewal') {
      const res = await fetch(`/api/portal/renewal?token=${encodeURIComponent(token)}`);
      const data = await res.json();
      if (!res.ok) {
        document.getElementById('portalContent').innerHTML = `<p style="color:var(--rose)">${esc(data.error || 'Invalid renewal link')}</p>`;
        return;
      }
      renderRenewal(data.contract);
      return;
    }

    const res = await fetch(`/api/portal/assessment?token=${encodeURIComponent(token)}`);
    const data = await res.json();
    if (res.status === 403 && data.code === 'PIN_REQUIRED') {
      document.getElementById('pinGatePanel').style.display = 'block';
      document.getElementById('pinGateTitle').textContent = `${data.workspaceName}: ${data.title}`;
      document.getElementById('portalContent').innerHTML = '<p style="color:var(--text-muted)">Enter the access PIN provided by the security team to unlock this assessment.</p>';
      return;
    }
    if (!res.ok) {
      document.getElementById('portalContent').innerHTML = `<p style="color:var(--rose)">${esc(data.error || 'Unable to open portal')}</p>`;
      return;
    }
    renderAssessment(data.assessment);
  }

  document.getElementById('pinForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const pin = document.getElementById('pinInput').value.trim();
    const res = await fetch('/api/portal/unlock', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token, pin })
    });
    const data = await res.json();
    if (!res.ok) {
      showToast(data.error || 'Invalid PIN');
      return;
    }
    activePin = pin;
    renderAssessment(data.assessment);
  });

  init();
})();
