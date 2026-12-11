'use strict';

(function () {
  const scriptEl = document.currentScript;
  const baseUrl = (scriptEl && scriptEl.getAttribute('data-base-url')) || (scriptEl ? new URL(scriptEl.src).origin : window.location.origin);
  const targetSelector = (scriptEl && scriptEl.getAttribute('data-target')) || null;
  const host = targetSelector ? document.querySelector(targetSelector) : document.createElement('div');
  if (!host) return;
  if (!targetSelector && scriptEl && scriptEl.parentNode) {
    scriptEl.parentNode.insertBefore(host, scriptEl.nextSibling);
  }
  const shadow = host.attachShadow({ mode: 'open' });

  function render(data, errMsg) {
    shadow.innerHTML = '';
    const style = document.createElement('style');
    style.textContent = `
      .af-badge {
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
        display: inline-flex; align-items: center; gap: 12px;
        background: #0f172a; color: #e2e8f0; border: 1px solid #1e3a5f;
        border-radius: 10px; padding: 10px 14px; font-size: 12px;
        box-shadow: 0 4px 16px rgba(2, 6, 23, 0.35);
      }
      .af-dot { width: 10px; height: 10px; border-radius: 50%; background: #34d399; flex-shrink: 0; }
      .af-dot.warn { background: #fbbf24; }
      .af-title { font-weight: 700; color: #f8fafc; font-size: 12.5px; }
      .af-meta { color: #94a3b8; font-size: 11px; margin-top: 2px; }
    `;
    const wrap = document.createElement('div');
    wrap.className = 'af-badge';
    const dot = document.createElement('span');
    dot.className = 'af-dot';
    const textWrap = document.createElement('div');
    const title = document.createElement('div');
    title.className = 'af-title';
    const meta = document.createElement('div');
    meta.className = 'af-meta';

    if (errMsg || !data) {
      dot.classList.add('warn');
      title.textContent = 'AssetForge Endpoint Compliance';
      meta.textContent = errMsg || 'Status unavailable';
    } else {
      if (data.complianceRatePct < 90) dot.classList.add('warn');
      title.textContent = `${data.workspace} — Endpoint Security Verified`;
      meta.textContent = `Disk Encrypted: ${data.encryptionCoveragePct}% · MDM: ${data.mdmCoveragePct}% · Compliant: ${data.complianceRatePct}% (${data.framework})`;
    }
    textWrap.appendChild(title);
    textWrap.appendChild(meta);
    wrap.appendChild(dot);
    wrap.appendChild(textWrap);
    shadow.appendChild(style);
    shadow.appendChild(wrap);
  }

  fetch(`${baseUrl.replace(/\/$/, '')}/api/public/posture`)
    .then((r) => (r.ok ? r.json() : Promise.reject(new Error(`HTTP ${r.status}`))))
    .then((data) => render(data, null))
    .catch((err) => render(null, err.message));
})();
