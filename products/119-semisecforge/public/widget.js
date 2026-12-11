'use strict';

(function mountSemiSecWidget() {
  const script = document.currentScript;
  const baseUrl = (script && script.getAttribute('data-url')) || window.location.origin;
  const host = document.createElement('div');
  host.setAttribute('data-semisecforge-widget', 'true');
  const shadow = host.attachShadow({ mode: 'open' });

  const box = document.createElement('div');
  box.style.cssText =
    'font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;border:1px solid #243452;border-radius:10px;padding:12px 14px;max-width:340px;font-size:13px;';
  const title = document.createElement('div');
  title.style.cssText = 'font-weight:700;color:#06b6d4;margin-bottom:6px;';
  title.textContent = 'SemiSecForge SEMI E187/E188 Posture';
  const body = document.createElement('div');
  body.textContent = 'Loading cleanroom posture...';
  box.appendChild(title);
  box.appendChild(body);
  shadow.appendChild(box);

  if (script && script.parentNode) {
    script.parentNode.insertBefore(host, script.nextSibling);
  } else {
    document.body.appendChild(host);
  }

  fetch(`${baseUrl.replace(/\/+$/, '')}/api/public/posture`)
    .then((r) => r.json())
    .then((data) => {
      body.textContent = `Fabs Cleared: ${data.clearedFabs}/${data.totalFabs} | Blocked: ${data.blockedFabs} | Freeze: ${data.globalFreeze ? 'ACTIVE' : 'OFF'}`;
    })
    .catch(() => {
      body.textContent = 'Unable to reach SemiSecForge posture endpoint.';
    });
})();
