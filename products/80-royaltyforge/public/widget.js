'use strict';

(function () {
  const scriptEl = document.currentScript;
  const baseUrl = (scriptEl && scriptEl.dataset && scriptEl.dataset.baseUrl)
    ? scriptEl.dataset.baseUrl.replace(/\/+$/, '')
    : (typeof window !== 'undefined' ? window.location.origin : '');

  const host = document.createElement('div');
  host.setAttribute('data-royaltyforge-widget', 'true');
  const shadow = host.attachShadow({ mode: 'open' });

  const style = document.createElement('style');
  style.textContent = [
    '.rf-badge{font-family:system-ui,sans-serif;display:inline-flex;align-items:center;gap:8px;padding:8px 14px;border-radius:999px;background:#121a2b;color:#e6eefc;border:1px solid #263554;font-size:12px;}',
    '.rf-dot{width:8px;height:8px;border-radius:50%;background:#10b981;}',
    '.rf-dot.block{background:#ef4444;}',
  ].join('');
  shadow.appendChild(style);

  const badge = document.createElement('div');
  badge.className = 'rf-badge';
  const dot = document.createElement('span');
  dot.className = 'rf-dot';
  const label = document.createElement('span');
  label.textContent = 'RoyaltyForge: Loading IP Royalty Posture...';
  badge.appendChild(dot);
  badge.appendChild(label);
  shadow.appendChild(badge);

  if (scriptEl && scriptEl.parentNode) {
    scriptEl.parentNode.insertBefore(host, scriptEl.nextSibling);
  } else if (typeof document !== 'undefined' && document.body) {
    document.body.appendChild(host);
  }

  fetch(`${baseUrl}/api/public/widget`)
    .then((r) => r.json())
    .then((data) => {
      if (!data.gateCleared) dot.classList.add('block');
      label.textContent = `RoyaltyForge ${data.gateDecision} · ${data.activeAgreements} IP Deals · ${data.certifiedStatements} RFST1 Certified`;
    })
    .catch(() => {
      dot.classList.add('block');
      label.textContent = 'RoyaltyForge: Posture Unavailable';
    });
})();
