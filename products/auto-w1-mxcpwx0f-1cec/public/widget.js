'use strict';

(function initDCSecForgeWidget() {
  const scriptEl = document.currentScript;
  if (!scriptEl) return;
  const token = scriptEl.getAttribute('data-token') || 'dcpt_hyperscale_tenant_demo_2026';
  const baseUrl = (scriptEl.getAttribute('data-base-url') || new URL(scriptEl.src).origin).replace(/\/$/, '');

  const host = document.createElement('div');
  scriptEl.parentNode.insertBefore(host, scriptEl.nextSibling);
  const shadow = host.attachShadow({ mode: 'open' });

  const style = document.createElement('style');
  style.textContent =
    '.card{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;border:1px solid #24344f;border-radius:10px;padding:12px 14px;max-width:360px;font-size:12px;}' +
    '.head{display:flex;justify-content:space-between;align-items:center;font-weight:700;margin-bottom:6px;}' +
    '.badge{background:#166534;color:#dcfce7;padding:2px 8px;border-radius:999px;font-size:11px;}' +
    '.meta{color:#94a3b8;line-height:1.4;}';
  const card = document.createElement('div');
  card.className = 'card';
  card.textContent = 'Loading DCSecForge Trust Badge...';
  shadow.appendChild(style);
  shadow.appendChild(card);

  fetch(`${baseUrl}/api/portal/${encodeURIComponent(token)}/summary`)
    .then((r) => r.json())
    .then((data) => {
      const fac = (data.facilities || [])[0];
      if (!fac) {
        card.textContent = 'DCSecForge: No facility published.';
        return;
      }
      card.textContent = '';
      const head = document.createElement('div');
      head.className = 'head';
      const title = document.createElement('span');
      title.textContent = `DCSecForge · ${fac.tier}`;
      const badge = document.createElement('span');
      badge.className = 'badge';
      badge.textContent = `${fac.readiness.score}/100 ${fac.readiness.grade}`;
      head.appendChild(title);
      head.appendChild(badge);

      const meta = document.createElement('div');
      meta.className = 'meta';
      const eed = fac.readiness.eedSummary;
      meta.textContent =
        `${fac.name} (${fac.eedFacilityId}) · ${fac.readiness.nis2EntityType}` +
        (eed ? ` · PUE ${eed.pueFormatted} · REF ${eed.refPercentFormatted}%` : '');
      card.appendChild(head);
      card.appendChild(meta);
    })
    .catch(() => {
      card.textContent = 'DCSecForge Trust Badge unavailable.';
    });
})();
