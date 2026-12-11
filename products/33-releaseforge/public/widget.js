(() => {
  'use strict';

  const scriptEl = document.currentScript;
  const origin = scriptEl ? new URL(scriptEl.src).origin : location.origin;
  const slug = (scriptEl && scriptEl.dataset.slug) || window.__RELEASEFORGE_DEFAULT_SLUG__ || '';

  const host = document.createElement('div');
  host.setAttribute('data-releaseforge-widget', '1');
  const shadow = host.attachShadow({ mode: 'open' });

  shadow.innerHTML = `
    <style>
      .rf-btn {
        position: fixed; right: 18px; bottom: 18px; z-index: 99999;
        background: #0f172a; color: #f8fafc; border: 1px solid #38bdf8;
        border-radius: 999px; padding: 9px 14px; font: 600 13px/1 system-ui, sans-serif;
        cursor: pointer; box-shadow: 0 8px 24px rgba(0,0,0,0.35);
      }
      .rf-dot { display: inline-block; width: 8px; height: 8px; border-radius: 50%; margin-right: 7px; background: #22c55e; }
      .rf-dot.frozen { background: #ef4444; }
      .rf-panel {
        display: none; position: fixed; right: 18px; bottom: 64px; z-index: 99999;
        width: 340px; max-height: 420px; overflow-y: auto;
        background: #0f172a; color: #f1f5f9; border: 1px solid #334155;
        border-radius: 12px; padding: 14px; font: 13px/1.45 system-ui, sans-serif;
        box-shadow: 0 12px 32px rgba(0,0,0,0.45);
      }
      .rf-item { border-bottom: 1px solid #1e293b; padding: 8px 0; }
      .rf-item:last-child { border-bottom: none; }
      .rf-ver { color: #38bdf8; font-family: monospace; font-size: 12px; }
    </style>
    <button class="rf-btn" id="rfToggle"><span class="rf-dot" id="rfDot"></span>What's New</button>
    <div class="rf-panel" id="rfPanel">Loading releases...</div>
  `;

  document.body.appendChild(host);
  const toggleBtn = shadow.getElementById('rfToggle');
  const panel = shadow.getElementById('rfPanel');
  const dot = shadow.getElementById('rfDot');

  function esc(str) {
    return String(str ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  }

  toggleBtn.addEventListener('click', () => {
    panel.style.display = panel.style.display === 'block' ? 'none' : 'block';
  });

  const url = slug ? `${origin}/api/public/changelog?slug=${encodeURIComponent(slug)}` : `${origin}/api/public/changelog`;
  fetch(url)
    .then((r) => r.json())
    .then((data) => {
      if (data.productionFreeze && data.productionFreeze.frozen) {
        dot.classList.add('frozen');
      }
      const items = (data.releases || []).slice(0, 6);
      panel.innerHTML = `<div style="font-weight:700;margin-bottom:8px">${esc(data.workspace?.name || 'Release Notes')}</div>` +
        (items.length
          ? items.map((r) => `<div class="rf-item"><div class="rf-ver">${esc(r.serviceName)} ${esc(r.version)}</div><div><strong>${esc(r.title)}</strong></div><div style="color:#94a3b8">${esc(r.publicReleaseNotes)}</div></div>`).join('')
          : '<div style="color:#94a3b8">No published updates yet.</div>');
    })
    .catch(() => {
      panel.textContent = 'Unable to load release notes.';
    });
})();
