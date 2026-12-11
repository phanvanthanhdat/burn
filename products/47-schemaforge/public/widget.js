'use strict';

(() => {
  const scriptEl = document.currentScript;
  const hostAttr = scriptEl && scriptEl.getAttribute('data-schemaforge-host');
  const origin = hostAttr || (scriptEl && scriptEl.src ? new URL(scriptEl.src).origin : window.location.origin);

  const container = document.createElement('div');
  const shadow = container.attachShadow({ mode: 'open' });

  const style = document.createElement('style');
  style.textContent = [
    '.sf-badge { display: inline-flex; align-items: center; gap: 10px; padding: 8px 14px; border-radius: 999px; background: #0f172a; color: #e2e8f0; border: 1px solid #1e293b; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; font-size: 12px; }',
    '.sf-dot { width: 9px; height: 9px; border-radius: 50%; background: #22c55e; }',
    '.sf-dot.warn { background: #f59e0b; }',
    '.sf-dot.err { background: #ef4444; }',
    '.sf-grade { font-weight: 700; color: #38bdf8; }'
  ].join('\n');

  const badge = document.createElement('div');
  badge.className = 'sf-badge';
  badge.textContent = 'SchemaForge API Contract Health: Loading...';

  shadow.appendChild(style);
  shadow.appendChild(badge);
  if (scriptEl && scriptEl.parentNode) {
    scriptEl.parentNode.insertBefore(container, scriptEl.nextSibling);
  } else {
    document.body.appendChild(container);
  }

  fetch(`${origin.replace(/\/$/, '')}/api/widget/summary`)
    .then((r) => r.json())
    .then((d) => {
      badge.textContent = '';
      const dot = document.createElement('span');
      dot.className = d.overdueSunsets > 0 ? 'sf-dot err' : d.postureScore < 80 ? 'sf-dot warn' : 'sf-dot';
      const txt = document.createElement('span');
      txt.textContent = `API Contract Health: ${d.postureScore}/100 `;
      const grade = document.createElement('span');
      grade.className = 'sf-grade';
      grade.textContent = `Grade ${d.postureGrade} (${d.totalApis} APIs)`;
      badge.appendChild(dot);
      badge.appendChild(txt);
      badge.appendChild(grade);
    })
    .catch(() => {
      badge.textContent = 'SchemaForge API Contract Health: Unavailable';
    });
})();
