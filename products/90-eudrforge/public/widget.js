'use strict';

(function () {
  const scriptEl = document.currentScript;
  const baseUrl = (scriptEl && scriptEl.getAttribute('data-api-base')) || window.location.origin;
  const host = document.createElement('div');
  host.setAttribute('data-eudrforge-widget', 'true');
  const shadow = host.attachShadow({ mode: 'open' });

  const box = document.createElement('div');
  box.setAttribute('part', 'badge');
  box.textContent = 'EUDRForge: Verifying EU 2023/1115 Deforestation-Free Posture...';
  shadow.appendChild(box);

  if (scriptEl && scriptEl.parentNode) {
    scriptEl.parentNode.insertBefore(host, scriptEl.nextSibling);
  } else if (document.body) {
    document.body.appendChild(host);
  }

  fetch(`${baseUrl.replace(/\/+$/, '')}/api/public/posture`)
    .then((r) => r.json())
    .then((data) => {
      box.textContent = `EUDRForge Posture: ${data.readinessPct}% Ready | ${data.shipmentsPassingGate}/${data.shipmentsTotal} Shipments Cleared | ${data.deforestationFreePlots}/${data.plotsTotal} Post-2020 Clear Plots | ${data.ddsCertifiedCount} TRACES DDS Certified`;
    })
    .catch(() => {
      box.textContent = 'EUDRForge Posture Unavailable';
    });
})();
