'use strict';

(function () {
  const scriptEl = document.currentScript;
  const baseUrl = (scriptEl && scriptEl.getAttribute('data-api-base')) || window.location.origin;
  const host = document.createElement('div');
  host.setAttribute('data-conflictforge-widget', 'true');
  const shadow = host.attachShadow({ mode: 'open' });

  const box = document.createElement('div');
  box.setAttribute('part', 'badge');
  box.textContent = 'ConflictForge: Verifying Responsible Minerals Posture...';
  shadow.appendChild(box);

  if (scriptEl && scriptEl.parentNode) {
    scriptEl.parentNode.insertBefore(host, scriptEl.nextSibling);
  } else if (document.body) {
    document.body.appendChild(host);
  }

  fetch(`${baseUrl.replace(/\/+$/, '')}/api/public/posture`)
    .then((r) => r.json())
    .then((data) => {
      box.textContent = `ConflictForge 3TG/UFLPA Posture: OECD ${data.oecdReadinessPct}% | ${data.rmapConformantSmelters}/${data.totalTrackedSmelters} RMAP Smelters | ${data.productsPassingGate}/${data.productsTotal} Products Cleared`;
    })
    .catch(() => {
      box.textContent = 'ConflictForge Posture Unavailable';
    });
})();
