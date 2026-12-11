(function () {
  'use strict';

  const params = new URLSearchParams(window.location.search);
  let portalToken = params.get('token') || '';

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function toast(msg) {
    const el = document.getElementById('toast');
    el.textContent = msg;
    el.style.display = 'block';
    clearTimeout(toast._t);
    toast._t = setTimeout(() => { el.style.display = 'none'; }, 3500);
  }

  async function portalApi(path, options = {}) {
    const headers = { 'X-Portal-Token': portalToken, ...(options.headers || {}) };
    if (options.body && typeof options.body === 'object') {
      headers['Content-Type'] = 'application/json';
      options.body = JSON.stringify(options.body);
    }
    const res = await fetch(path, { ...options, headers });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  function renderPlan(plan) {
    document.getElementById('pin-gate').style.display = 'none';
    document.getElementById('portal-error').style.display = 'none';
    document.getElementById('portal-content').style.display = 'block';

    document.getElementById('portal-header').innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:flex-start;flex-wrap:wrap;gap:12px;">
        <div>
          <div style="font-size:12px;color:var(--muted);">${esc(plan.workspace.name)} — Client Implementation Hub</div>
          <h2 style="margin:4px 0;">${esc(plan.title)}</h2>
          <div style="font-size:13px;color:var(--muted);">Implementation Lead: ${esc(plan.csmName)} (${esc(plan.csmEmail)}) | Target Go-Live: <strong>${esc(plan.targetGoLiveDate)}</strong></div>
        </div>
        <div>
          <a class="btn btn-sm btn-secondary" target="_blank" href="/api/portal/pack.html?token=${encodeURIComponent(portalToken)}">Print A4 Implementation Pack</a>
        </div>
      </div>
      <div style="margin-top:14px;">
        <div style="display:flex;justify-content:space-between;font-size:12px;margin-bottom:4px;">
          <span>Overall Onboarding Progress</span>
          <strong>${plan.completedCount}/${plan.totalTasks} tasks (${plan.progressPct}%)</strong>
        </div>
        <div class="progress-bar"><div class="progress-fill" style="width:${plan.progressPct}%"></div></div>
      </div>
    `;

    document.getElementById('portal-milestones').innerHTML = (plan.milestones || [])
      .map((m) => `
        <div class="card" style="background:var(--surface-2);">
          <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">
            <div>
              <strong>${esc(m.title)}</strong> <span class="badge badge-${esc(m.status)}">${esc(m.status)}</span>
              <div style="font-size:12px;color:var(--muted);">Target: ${esc(m.targetDate)} — ${esc(m.description)}</div>
            </div>
            ${
              m.signOff
                ? `<div class="mono" style="color:#6ee7b7;font-size:11px;">Signed by ${esc(m.signOff.signerName)} (Ed25519:${esc(m.signOff.kid)})</div>`
                : m.requiresSignOff
                  ? `<button class="btn btn-sm" data-portal-sign="${esc(m.id)}">Sign Off Milestone</button>`
                  : ''
            }
          </div>
        </div>`)
      .join('');

    document.querySelectorAll('[data-portal-sign]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          const signerName = window.prompt('Enter your full name to sign off:', plan.clientContactName || '');
          if (!signerName) return;
          const signerEmail = window.prompt('Enter your business email:', '');
          if (!signerEmail) return;
          const out = await portalApi(`/api/portal/milestones/${encodeURIComponent(btn.dataset.portalSign)}/signoff`, {
            method: 'POST',
            body: { signerName, signerEmail, signerTitle: 'Authorized Approver' }
          });
          toast('Milestone signed with Ed25519 certificate!');
          renderPlan(out.plan);
        } catch (err) { toast(err.message); }
      });
    });

    document.getElementById('portal-tasks').innerHTML = (plan.tasks || [])
      .map((t) => {
        const intakeHtml = (t.intakeSchema || []).length
          ? `<form class="intake-form" data-intake-task="${esc(t.id)}" style="margin-top:10px;padding:10px;background:#0d1426;border-radius:8px;">
              <div style="font-size:12px;font-weight:600;margin-bottom:8px;">Required Client Intake Information</div>
              ${t.intakeSchema
                .map((f) => {
                  const val = t.intakeSubmission?.values?.[f.key] ?? '';
                  if (f.type === 'select') {
                    return `<div style="margin-bottom:6px;"><label style="font-size:11px;display:block;">${esc(f.label)}</label><select name="${esc(f.key)}">${f.options.map((o) => `<option value="${esc(o)}" ${o === val ? 'selected' : ''}>${esc(o)}</option>`).join('')}</select></div>`;
                  }
                  if (f.type === 'checkbox') {
                    return `<div style="margin-bottom:6px;"><label style="font-size:12px;"><input type="checkbox" name="${esc(f.key)}" ${val ? 'checked' : ''} /> ${esc(f.label)}</label></div>`;
                  }
                  return `<div style="margin-bottom:6px;"><label style="font-size:11px;display:block;">${esc(f.label)}</label><input name="${esc(f.key)}" type="${f.type === 'email' || f.type === 'url' || f.type === 'date' ? f.type : 'text'}" value="${esc(val)}" placeholder="${esc(f.placeholder)}" style="width:100%;" /></div>`;
                })
                .join('')}
              <button class="btn btn-sm" type="submit">Save &amp; Submit Intake</button>
            </form>`
          : '';

        const commentsHtml = (t.comments || []).length
          ? `<div style="margin-top:8px;font-size:12px;">${t.comments.map((c) => `<div style="padding:4px 0;border-top:1px solid var(--border);"><strong>${esc(c.authorName)}:</strong> ${esc(c.body)}</div>`).join('')}</div>`
          : '';

        return `
          <div class="card" style="background:var(--surface-2);">
            <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:10px;flex-wrap:wrap;">
              <div>
                <strong>${esc(t.title)}</strong>
                <span class="badge badge-${esc(t.status)}">${esc(t.status)}</span>
                <div style="font-size:12px;color:var(--muted);">Owner: ${esc(t.ownerRole.toUpperCase())} | Due: ${esc(t.dueDate)}</div>
                <div style="font-size:13px;margin-top:4px;">${esc(t.description)}</div>
              </div>
              <div class="controls">
                ${t.status !== 'completed' ? `<button class="btn btn-sm" data-portal-done="${esc(t.id)}">Mark Complete</button>` : ''}
                <button class="btn btn-sm btn-secondary" data-portal-comment="${esc(t.id)}">Comment</button>
              </div>
            </div>
            ${intakeHtml}
            ${commentsHtml}
          </div>`;
      })
      .join('');

    document.querySelectorAll('[data-portal-done]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          const out = await portalApi(`/api/portal/tasks/${encodeURIComponent(btn.dataset.portalDone)}`, {
            method: 'PATCH',
            body: { status: 'completed' }
          });
          toast('Task marked complete!');
          renderPlan(out.plan);
        } catch (err) { toast(err.message); }
      });
    });

    document.querySelectorAll('[data-portal-comment]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const body = window.prompt('Add a public comment for your Implementation Team:');
        if (!body) return;
        try {
          const out = await portalApi(`/api/portal/tasks/${encodeURIComponent(btn.dataset.portalComment)}/comments`, {
            method: 'POST',
            body: { body, authorName: plan.clientContactName }
          });
          toast('Comment posted');
          renderPlan(out.plan);
        } catch (err) { toast(err.message); }
      });
    });

    document.querySelectorAll('.intake-form').forEach((form) => {
      form.addEventListener('submit', async (e) => {
        e.preventDefault();
        const values = {};
        for (const el of form.elements) {
          if (!el.name) continue;
          values[el.name] = el.type === 'checkbox' ? el.checked : el.value;
        }
        try {
          const out = await portalApi(`/api/portal/tasks/${encodeURIComponent(form.dataset.intakeTask)}/intake`, {
            method: 'POST',
            body: { values, autoComplete: true }
          });
          toast('Intake submitted!');
          renderPlan(out.plan);
        } catch (err) { toast(err.message); }
      });
    });
  }

  document.getElementById('pin-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const pin = document.getElementById('pin-input').value;
      const out = await portalApi('/api/portal/unlock', { method: 'POST', body: { pin } });
      if (out.token) portalToken = out.token;
      renderPlan(out.plan);
    } catch (err) {
      document.getElementById('pin-error').textContent = err.message;
    }
  });

  async function init() {
    if (!portalToken) {
      const errEl = document.getElementById('portal-error');
      errEl.style.display = 'block';
      errEl.textContent = 'Missing ?token= parameter. Request a signed Implementation Hub link from your CSM.';
      return;
    }
    try {
      const data = await portalApi('/api/portal/plan');
      if (data.pinRequired) {
        document.getElementById('pin-title').textContent = `${data.clientName} — Enter Access PIN`;
        document.getElementById('pin-gate').style.display = 'block';
      } else {
        renderPlan(data.plan);
      }
    } catch (err) {
      const errEl = document.getElementById('portal-error');
      errEl.style.display = 'block';
      errEl.textContent = err.message;
    }
  }

  init();
})();
