'use strict';

(function initNis2PostureWidget() {
  const scriptEl = document.currentScript;
  const baseUrl = (scriptEl && scriptEl.getAttribute('data-url')) || window.location.origin;
  const mountId = (scriptEl && scriptEl.getAttribute('data-mount')) || 'nis2forge-posture-widget';

  let host = document.getElementById(mountId);
  if (!host) {
    host = document.createElement('div');
    host.id = mountId;
    document.body.appendChild(host);
  }
  const shadow = host.attachShadow({ mode: 'open' });

  const box = document.createElement('div');
  box.setAttribute('part', 'nis2-widget');
  const title = document.createElement('strong');
  title.textContent = 'EU NIS2 (2022/2555) Live Compliance Posture';
  const status = document.createElement('div');
  status.textContent = 'Loading posture...';
  box.appendChild(title);
  box.appendChild(status);
  shadow.appendChild(box);

  fetch(`${String(baseUrl).replace(/\/+$/, '')}/api/public/posture`)
    .then((r) => r.json())
    .then((data) => {
      status.textContent =
        `${data.compliantCount}/${data.totalEntities} EU Entities Compliant · ${data.essentialEntities} Essential · ${data.importantEntities} Important`;
    })
    .catch(() => {
      status.textContent = 'NIS2 posture telemetry unavailable';
    });
})();
