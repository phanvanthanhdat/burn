'use strict';

(function initSanctionForgeWidget() {
  const scriptEl = document.currentScript;
  const baseUrl = (scriptEl && scriptEl.getAttribute('data-base-url')) || window.location.origin;
  const mountId = (scriptEl && scriptEl.getAttribute('data-mount-id')) || 'sanctionforge-badge';

  function renderBadge(data) {
    let host = document.getElementById(mountId);
    if (!host) {
      host = document.createElement('div');
      host.id = mountId;
      document.body.appendChild(host);
    }
    const shadow = host.shadowRoot || host.attachShadow({ mode: 'open' });
    while (shadow.firstChild) shadow.removeChild(shadow.firstChild);

    const style = document.createElement('style');
    style.textContent =
      '.sf-pill{display:inline-flex;align-items:center;gap:8px;padding:6px 12px;border-radius:999px;background:#0f172a;color:#f8fafc;border:1px solid #334155;font-family:sans-serif;font-size:12px;font-weight:600;}' +
      '.sf-dot{width:8px;height:8px;border-radius:50%;background:#22c55e;}' +
      '.sf-dot.block{background:#ef4444;}';
    shadow.appendChild(style);

    const pill = document.createElement('div');
    pill.className = 'sf-pill';
    const dot = document.createElement('span');
    dot.className = data.gateDecision === 'ALLOW' ? 'sf-dot' : 'sf-dot block';
    const text = document.createElement('span');
    text.textContent = `SanctionForge Export Control: ${data.gateDecision} (${data.classifiedProductsCount || 0} ECCN Products)`;
    pill.appendChild(dot);
    pill.appendChild(text);
    shadow.appendChild(pill);
  }

  fetch(`${baseUrl.replace(/\/$/, '')}/api/public/posture`)
    .then((r) => r.json())
    .then(renderBadge)
    .catch(() => {});
})();
