'use strict';

(function initCbamForgeWidget() {
  const scriptEl = document.currentScript;
  const baseUrl = (scriptEl && scriptEl.getAttribute('data-url')) || '';
  const mountId = (scriptEl && scriptEl.getAttribute('data-mount')) || 'cbamforge-widget';
  let host = document.getElementById(mountId);
  if (!host) {
    host = document.createElement('div');
    host.id = mountId;
    document.body.appendChild(host);
  }
  const shadow = host.attachShadow({ mode: 'open' });
  const style = document.createElement('style');
  style.textContent =
    '.cf-pill{font-family:system-ui,sans-serif;display:inline-flex;gap:8px;align-items:center;padding:8px 14px;border-radius:999px;background:#0f172a;color:#f8fafc;border:1px solid #334155;font-size:13px}.cf-dot{width:8px;height:8px;border-radius:50%;background:#22c55e}.cf-dot.warn{background:#f59e0b}';
  const pill = document.createElement('div');
  pill.className = 'cf-pill';
  const dot = document.createElement('span');
  dot.className = 'cf-dot';
  const label = document.createElement('span');
  label.textContent = 'CBAMForge: Loading posture...';
  pill.append(dot, label);
  shadow.append(style, pill);

  fetch(`${baseUrl}/api/public/posture`)
    .then((r) => r.json())
    .then((data) => {
      if (data.status !== 'COMPLIANT') dot.classList.add('warn');
      label.textContent = `EU/UK CBAM ${data.status} | Verified Mills: ${data.verifiedInstallationsPct}%`;
    })
    .catch(() => {
      dot.classList.add('warn');
      label.textContent = 'CBAMForge Posture Unavailable';
    });
})();
