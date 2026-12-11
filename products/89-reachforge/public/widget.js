'use strict';

(function () {
  const scriptEl = document.currentScript;
  const baseUrl = (scriptEl && scriptEl.getAttribute('data-api-base')) || window.location.origin;
  const host = document.createElement('div');
  host.setAttribute('data-reachforge-widget', 'true');
  const shadow = host.attachShadow({ mode: 'open' });

  const box = document.createElement('div');
  box.setAttribute('part', 'badge');
  box.textContent = 'ReachForge: Verifying EU REACH / RoHS 3 / SCIP Posture...';
  shadow.appendChild(box);

  if (scriptEl && scriptEl.parentNode) {
    scriptEl.parentNode.insertBefore(host, scriptEl.nextSibling);
  } else if (document.body) {
    document.body.appendChild(host);
  }

  fetch(`${baseUrl.replace(/\/+$/, '')}/api/public/posture`)
    .then((r) => r.json())
    .then((data) => {
      box.textContent = `ReachForge Chemical Posture: ${data.readinessPct}% Ready | ${data.productsPassingGate}/${data.productsTotal} SKUs Cleared | ${data.scipCertifiedCount}/${data.scipRequiredCount} SCIP Dossiers Filed`;
    })
    .catch(() => {
      box.textContent = 'ReachForge Posture Unavailable';
    });
})();
