'use strict';

(function () {
  if (typeof document === 'undefined' || typeof window === 'undefined') return;
  const currentScript = document.currentScript;
  const srcUrl = currentScript && currentScript.src ? new URL(currentScript.src) : new URL(window.location.href);
  const origin = srcUrl.origin;
  const match = srcUrl.pathname.match(/\/widget\/([a-z0-9-]+)\.js$/i);
  const slug = match ? match[1] : 'default';

  const host = document.createElement('div');
  host.setAttribute('data-keyforge-widget', slug);
  if (currentScript && currentScript.parentNode) {
    currentScript.parentNode.insertBefore(host, currentScript.nextSibling);
  } else {
    document.body.appendChild(host);
  }

  const shadow = host.attachShadow({ mode: 'open' });
  const style = document.createElement('style');
  style.textContent = [
    '.kf-badge{font-family:-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif;display:inline-flex;align-items:center;gap:10px;padding:8px 14px;border-radius:10px;background:#0f172a;color:#f1f5f9;border:1px solid #233352;font-size:12px;}',
    '.kf-dot{width:10px;height:10px;border-radius:50%;background:#10b981;}',
    '.kf-dot.warn{background:#f59e0b;}',
    '.kf-dot.crit{background:#ef4444;}',
    '.kf-score{font-weight:700;color:#6ee7b7;}',
    '.kf-meta{color:#94a3b8;font-size:11px;}',
  ].join('');

  const card = document.createElement('div');
  card.className = 'kf-badge';
  const dot = document.createElement('span');
  dot.className = 'kf-dot';
  const body = document.createElement('div');
  const line1 = document.createElement('div');
  line1.textContent = 'KeyForge NHI Posture: Loading...';
  const line2 = document.createElement('div');
  line2.className = 'kf-meta';
  body.appendChild(line1);
  body.appendChild(line2);
  card.appendChild(dot);
  card.appendChild(body);
  shadow.appendChild(style);
  shadow.appendChild(card);

  fetch(origin + '/api/public/posture/' + encodeURIComponent(slug))
    .then(function (r) {
      return r.json();
    })
    .then(function (data) {
      const score = Number(data.postureScore || 0);
      if (score < 60) dot.className = 'kf-dot crit';
      else if (score < 85) dot.className = 'kf-dot warn';
      line1.textContent = '';
      const title = document.createTextNode((data.organizationName || 'KeyForge') + ' NHI Hygiene ');
      const scoreSpan = document.createElement('span');
      scoreSpan.className = 'kf-score';
      scoreSpan.textContent = score + '/100 (' + (data.grade || '-') + ')';
      line1.appendChild(title);
      line1.appendChild(scoreSpan);
      line2.textContent =
        'Active NHIs: ' +
        String(data.activeIdentities || 0) +
        ' | Orphaned: ' +
        String(data.orphanedCount || 0) +
        ' | SOC2 CC6.1 / PCI-DSS 4.0';
    })
    .catch(function () {
      line1.textContent = 'KeyForge NHI Posture Unavailable';
    });
})();
