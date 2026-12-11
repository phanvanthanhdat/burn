'use strict';

(function () {
  const scriptEl = document.currentScript;
  const targetSelector = (scriptEl && scriptEl.getAttribute('data-target')) || '#windsecforge-badge';
  const apiBase = (scriptEl && scriptEl.getAttribute('data-api')) || '';

  async function mount() {
    const host = document.querySelector(targetSelector);
    if (!host) return;
    const shadow = host.shadowRoot || host.attachShadow({ mode: 'open' });
    try {
      const res = await fetch(`${apiBase}/api/widget-summary`);
      const data = await res.json();
      shadow.innerHTML = `
        <style>
          .wsf-card { font-family: system-ui, sans-serif; background: #0d1f30; color: #e2f1ff; border: 1px solid #1e3a56; border-radius: 10px; padding: 12px 16px; display: inline-flex; gap: 14px; align-items: center; }
          .wsf-dot { width: 10px; height: 10px; border-radius: 50%; background: ${data.otaFreezeActive ? '#ef4444' : '#10b981'}; }
          .wsf-title { font-weight: 700; font-size: 13px; color: #38bdf8; }
          .wsf-meta { font-size: 12px; color: #94a3b8; }
        </style>
        <div class="wsf-card">
          <span class="wsf-dot"></span>
          <div>
            <div class="wsf-title">WindSecForge Verified OT Posture</div>
            <div class="wsf-meta">${Number(data.certifiedFarms)}/${Number(data.totalFarms)} Wind Farms Certified &bull; ${Number(data.totalInstalledMw)} MW &bull; ${Number(data.avgReadinessPct)}% Readiness</div>
          </div>
        </div>
      `;
    } catch {
      shadow.textContent = 'WindSecForge status unavailable';
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', mount);
  } else {
    mount();
  }
})();
