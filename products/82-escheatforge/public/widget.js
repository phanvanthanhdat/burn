'use strict';

(() => {
  const scriptEl = document.currentScript;
  const origin = (scriptEl && scriptEl.dataset && scriptEl.dataset.origin) || '';
  const cycle = (scriptEl && scriptEl.dataset && scriptEl.dataset.cycle) || '2026-FALL';
  const mount = document.createElement('div');
  if (scriptEl && scriptEl.parentNode) {
    scriptEl.parentNode.insertBefore(mount, scriptEl.nextSibling);
  } else if (document.body) {
    document.body.appendChild(mount);
  }
  const shadow = mount.attachShadow ? mount.attachShadow({ mode: 'open' }) : mount;
  const style = document.createElement('style');
  style.textContent =
    '.ef-badge{display:inline-flex;align-items:center;gap:8px;padding:8px 12px;border-radius:8px;background:#0f172a;color:#e2e8f0;font:600 12px/1.3 system-ui,sans-serif;border:1px solid #334155}.ef-dot{width:8px;height:8px;border-radius:50%;background:#22c55e}.ef-dot.warn{background:#f59e0b}';
  const wrap = document.createElement('div');
  wrap.className = 'ef-badge';
  const dot = document.createElement('span');
  dot.className = 'ef-dot';
  const label = document.createElement('span');
  label.textContent = 'EscheatForge RUUPA Posture: Loading...';
  wrap.appendChild(dot);
  wrap.appendChild(label);
  shadow.appendChild(style);
  shadow.appendChild(wrap);

  fetch(`${origin}/api/public/posture?cycle=${encodeURIComponent(cycle)}`)
    .then((r) => r.json())
    .then((d) => {
      if (d.gateStatus !== 'PASS') dot.classList.add('warn');
      label.textContent = `${d.workspaceName} | RUUPA ${d.cycleKey}: ${d.gateStatus} (Grade ${d.postureGrade})`;
    })
    .catch(() => {
      dot.classList.add('warn');
      label.textContent = 'EscheatForge RUUPA Posture Unavailable';
    });
})();
