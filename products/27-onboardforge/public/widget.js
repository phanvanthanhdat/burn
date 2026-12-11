(function () {
  'use strict';

  const BASE_URL = __ONBOARDFORGE_BASE_URL__;
  const WORKSPACE_KEY = __ONBOARDFORGE_WORKSPACE_KEY__;
  const WORKSPACE_NAME = __ONBOARDFORGE_WORKSPACE_NAME__;
  const BRAND_COLOR = __ONBOARDFORGE_BRAND_COLOR__;

  const currentScript = document.currentScript;
  const portalToken = currentScript ? currentScript.getAttribute('data-portal-token') || '' : '';

  const host = document.createElement('div');
  host.id = 'onboardforge-widget-host';
  document.body.appendChild(host);
  const shadow = host.attachShadow({ mode: 'open' });

  shadow.innerHTML = `
    <style>
      .of-fab {
        position: fixed; bottom: 20px; right: 20px; z-index: 2147483000;
        background: ${BRAND_COLOR}; color: #fff; border: none; border-radius: 999px;
        padding: 12px 18px; font: 600 13px/1 system-ui, sans-serif; cursor: pointer;
        box-shadow: 0 8px 24px rgba(15, 23, 42, 0.35);
      }
      .of-drawer {
        position: fixed; bottom: 72px; right: 20px; width: 360px; max-width: calc(100vw - 40px);
        max-height: 70vh; overflow-y: auto; z-index: 2147483000; display: none;
        background: #0f172a; color: #f8fafc; border: 1px solid rgba(148,163,184,0.25);
        border-radius: 12px; padding: 16px; font: 13px/1.45 system-ui, sans-serif;
        box-shadow: 0 14px 40px rgba(0,0,0,0.45);
      }
      .of-drawer.open { display: block; }
      .of-task { padding: 8px 0; border-bottom: 1px solid rgba(148,163,184,0.16); display: flex; justify-content: space-between; gap: 8px; }
      .of-btn { background: ${BRAND_COLOR}; color: #fff; border: none; border-radius: 6px; padding: 5px 10px; font-size: 11px; cursor: pointer; }
      .of-link { color: #93c5fd; font-size: 12px; text-decoration: none; }
    </style>
    <button class="of-fab" id="of-fab">Onboarding Checklist</button>
    <div class="of-drawer" id="of-drawer">
      <div style="font-weight:700;font-size:15px;margin-bottom:4px;">${WORKSPACE_NAME}</div>
      <div id="of-body" style="color:#cbd5e1;">Loading checklist...</div>
    </div>
  `;

  const fab = shadow.getElementById('of-fab');
  const drawer = shadow.getElementById('of-drawer');
  const bodyEl = shadow.getElementById('of-body');

  function esc(s) {
    return String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  }

  async function loadWidget() {
    const headers = portalToken ? { 'X-Portal-Token': portalToken } : {};
    const res = await fetch(`${BASE_URL}/api/widget/${encodeURIComponent(WORKSPACE_KEY)}/preview`, { headers });
    const data = await res.json();
    if (!res.ok) {
      bodyEl.textContent = data.error || 'Unable to load onboarding plan.';
      return;
    }
    if (data.pinRequired) {
      bodyEl.innerHTML = `<p>This Implementation Hub is PIN protected.</p><a class="of-link" target="_blank" href="${BASE_URL}/portal?token=${encodeURIComponent(portalToken)}">Open Protected Hub →</a>`;
      return;
    }
    if (!data.plan) {
      bodyEl.innerHTML = `<p>Welcome to ${esc(data.workspace.name)} Onboarding Hub.</p><p>Provide a signed <code>data-portal-token</code> to display your live checklist.</p>`;
      return;
    }
    const plan = data.plan;
    fab.textContent = `Onboarding (${plan.progressPct}%)`;
    bodyEl.innerHTML = `
      <div style="margin-bottom:10px;font-size:12px;color:#94a3b8;">${esc(plan.title)} — Target Go-Live: ${esc(plan.targetGoLiveDate)}</div>
      ${plan.tasks
        .map((t) => `<div class="of-task"><div><strong>${esc(t.title)}</strong><div style="font-size:11px;color:#94a3b8;">Due ${esc(t.dueDate)} • ${esc(t.status)}</div></div>${t.status !== 'completed' ? `<button class="of-btn" data-done="${esc(t.id)}">Done</button>` : '<span>✓</span>'}</div>`)
        .join('')}
      <div style="margin-top:12px;"><a class="of-link" target="_blank" href="${BASE_URL}/portal?token=${encodeURIComponent(portalToken)}">Open Full Client Implementation Hub →</a></div>
    `;

    bodyEl.querySelectorAll('[data-done]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        await fetch(`${BASE_URL}/api/portal/tasks/${encodeURIComponent(btn.dataset.done)}`, {
          method: 'PATCH',
          headers: { 'Content-Type': 'application/json', 'X-Portal-Token': portalToken },
          body: JSON.stringify({ status: 'completed' })
        });
        await loadWidget();
      });
    });
  }

  fab.addEventListener('click', () => {
    drawer.classList.toggle('open');
    if (drawer.classList.contains('open')) loadWidget().catch(() => {});
  });
})();
