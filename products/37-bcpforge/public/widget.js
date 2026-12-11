'use strict';

(function () {
  const scriptEl = document.currentScript;
  const origin = (scriptEl && scriptEl.getAttribute('data-origin')) ||
    (scriptEl && scriptEl.src ? new URL(scriptEl.src).origin : window.location.origin);
  const mountSelector = (scriptEl && scriptEl.getAttribute('data-target')) || null;

  function escapeText(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;');
  }

  function renderBadge(host, data) {
    const root = host.shadowRoot || host.attachShadow({ mode: 'open' });
    const score = Number(data.readinessScore || 0);
    const tone = score >= 85 ? '#10b981' : score >= 65 ? '#f59e0b' : '#ef4444';
    root.innerHTML = `
      <style>
        .bf-card {
          font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
          background: #0f172a;
          color: #f8fafc;
          border: 1px solid #1e293b;
          border-left: 4px solid ${tone};
          border-radius: 10px;
          padding: 12px 14px;
          max-width: 340px;
          box-shadow: 0 6px 18px rgba(0,0,0,0.22);
        }
        .bf-top { display: flex; justify-content: space-between; align-items: center; gap: 8px; }
        .bf-title { font-size: 13px; font-weight: 700; }
        .bf-score { font-size: 13px; font-weight: 700; color: ${tone}; }
        .bf-meta { font-size: 11px; color: #94a3b8; margin-top: 6px; line-height: 1.4; }
      </style>
      <div class="bf-card" role="status" aria-label="BCDR Resilience Status">
        <div class="bf-top">
          <span class="bf-title">${escapeText(data.organization)} &bull; BCDR Verified</span>
          <span class="bf-score">${escapeText(score)}/100 (${escapeText(data.grade)})</span>
        </div>
        <div class="bf-meta">
          SOC2 A1.3 / ISO 27001 / DORA &bull; Certified Drills: ${escapeText(data.certifiedDrills)} (${escapeText(data.drillPassRate)}% SLA) &bull; Verified Restores: ${escapeText(data.verifiedRestores)}
        </div>
      </div>
    `;
  }

  const host = mountSelector ? document.querySelector(mountSelector) : document.createElement('div');
  if (!mountSelector && scriptEl && scriptEl.parentNode) {
    scriptEl.parentNode.insertBefore(host, scriptEl.nextSibling);
  }
  if (!host) return;

  fetch(`${origin}/api/public/posture`)
    .then((r) => r.json())
    .then((data) => renderBadge(host, data))
    .catch(() => {
      // fail silently on host page
    });
})();
