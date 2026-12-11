(function () {
  'use strict';

  const currentScript = document.currentScript;
  const baseUrl = (currentScript && currentScript.getAttribute('data-grantforge-url')) || window.location.origin;

  function renderBadge(host, data) {
    const root = host.shadowRoot || host.attachShadow({ mode: 'open' });
    while (root.firstChild) root.removeChild(root.firstChild);

    const style = document.createElement('style');
    style.textContent = [
      ':host { display: inline-block; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }',
      '.gf-badge { display: inline-flex; align-items: center; gap: 10px; padding: 8px 14px; border-radius: 999px; background: #0f172a; color: #e2e8f0; border: 1px solid #1e293b; font-size: 12px; }',
      '.gf-dot { width: 9px; height: 9px; border-radius: 50%; background: #22c55e; }',
      '.gf-dot.warn { background: #f59e0b; }',
      '.gf-title { font-weight: 700; color: #f8fafc; }',
      '.gf-meta { color: #94a3b8; }'
    ].join('\n');

    const wrap = document.createElement('div');
    wrap.className = 'gf-badge';

    const dot = document.createElement('span');
    dot.className = data && data.auditReady ? 'gf-dot' : 'gf-dot warn';

    const title = document.createElement('span');
    title.className = 'gf-title';
    title.textContent = data ? `${data.organizationName} • R&D Tax Audit-Ready` : 'GrantForge Posture';

    const meta = document.createElement('span');
    meta.className = 'gf-meta';
    meta.textContent = data
      ? `${data.certifiedYearsCount}/${data.trackedYearsCount} Years Certified (${data.jurisdiction})`
      : 'Unavailable';

    wrap.appendChild(dot);
    wrap.appendChild(title);
    wrap.appendChild(meta);
    root.appendChild(style);
    root.appendChild(wrap);
  }

  function mountAll() {
    const hosts = document.querySelectorAll('[data-grantforge-badge]');
    if (!hosts.length) return;
    fetch(`${baseUrl.replace(/\/$/, '')}/api/public/posture`)
      .then((r) => r.json())
      .then((data) => {
        hosts.forEach((h) => renderBadge(h, data));
      })
      .catch(() => {
        hosts.forEach((h) => renderBadge(h, null));
      });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', mountAll);
  } else {
    mountAll();
  }
})();
