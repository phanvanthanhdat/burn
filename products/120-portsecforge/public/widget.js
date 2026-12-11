'use strict';

(function initPortSecWidget() {
  const scriptEl = document.currentScript;
  const origin = scriptEl && scriptEl.src ? new URL(scriptEl.src).origin : '';
  const host = document.createElement('div');
  const shadow = host.attachShadow({ mode: 'open' });

  const style = document.createElement('style');
  style.textContent =
    '.psf-badge{font-family:system-ui,sans-serif;display:inline-flex;align-items:center;gap:8px;padding:8px 12px;border-radius:8px;background:#0d1b2f;color:#e6eef8;border:1px solid #233c63;font-size:12px}.psf-dot{width:8px;height:8px;border-radius:50%;background:#10b981}.psf-dot.warn{background:#f59e0b}';

  const wrap = document.createElement('div');
  wrap.className = 'psf-badge';
  const dot = document.createElement('span');
  dot.className = 'psf-dot';
  const label = document.createElement('span');
  label.textContent = 'PortSecForge MTSA Posture: Loading...';
  wrap.append(dot, label);
  shadow.append(style, wrap);

  if (scriptEl && scriptEl.parentNode) {
    scriptEl.parentNode.insertBefore(host, scriptEl.nextSibling);
  } else if (document.body) {
    document.body.appendChild(host);
  }

  fetch(`${origin}/api/public/posture`)
    .then((r) => r.json())
    .then((d) => {
      if (d.status !== 'CLEARED') dot.classList.add('warn');
      label.textContent = `PortSecForge MTSA: ${d.terminalsPassed}/${d.totalTerminals} Cleared | ${d.totalStsCranes} STS Cranes`;
    })
    .catch(() => {
      dot.classList.add('warn');
      label.textContent = 'PortSecForge MTSA Posture Unavailable';
    });
})();
