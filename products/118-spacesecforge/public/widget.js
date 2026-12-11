'use strict';

(function mountSpaceSecForgeWidget() {
  const script = document.currentScript;
  const hostUrl = (script && script.getAttribute('data-url')) || '';
  const targetId = (script && script.getAttribute('data-target')) || null;
  const host = (targetId && document.getElementById(targetId)) || document.createElement('div');
  if (!targetId && script && script.parentNode) {
    script.parentNode.insertBefore(host, script.nextSibling);
  }
  const shadow = host.attachShadow ? host.attachShadow({ mode: 'open' }) : host;

  const style = document.createElement('style');
  style.textContent =
    '.ssf-card{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;border:1px solid #1e293b;border-radius:10px;padding:12px 14px;max-width:340px}' +
    '.ssf-title{font-weight:700;font-size:13px;color:#38bdf8;margin-bottom:6px}' +
    '.ssf-body{font-size:12px;color:#cbd5e1}';

  const card = document.createElement('div');
  card.className = 'ssf-card';
  const title = document.createElement('div');
  title.className = 'ssf-title';
  title.textContent = 'SpaceSecForge Orbital Cyber Posture';
  const body = document.createElement('div');
  body.className = 'ssf-body';
  body.textContent = 'Loading constellation telemetry...';
  card.appendChild(title);
  card.appendChild(body);
  shadow.replaceChildren(style, card);

  fetch(`${hostUrl}/api/public/posture`)
    .then((r) => r.json())
    .then((data) => {
      body.textContent = `Missions: ${data.clearedMissions}/${data.totalMissions} RF Cleared | Spacecraft: ${data.totalSpacecraft} | Freeze: ${data.globalFreezeActive ? 'ACTIVE' : 'NONE'}`;
    })
    .catch(() => {
      body.textContent = 'Orbital posture telemetry unavailable';
    });
})();
