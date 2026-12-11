'use strict';

(function initMiCAForgePostureWidget() {
  const scriptEl = document.currentScript;
  const rawBaseUrl =
    (scriptEl && (scriptEl.getAttribute('data-base-url') || scriptEl.getAttribute('data-url'))) ||
    window.location.origin;
  const mountId = (scriptEl && scriptEl.getAttribute('data-mount')) || 'micaforge-posture-widget';

  let host = document.getElementById(mountId);
  if (!host) {
    host = document.createElement('div');
    host.id = mountId;
    document.body.appendChild(host);
  }
  const shadow = host.attachShadow({ mode: 'open' });

  const container = document.createElement('div');
  container.setAttribute('part', 'micaforge-widget');

  const heading = document.createElement('strong');
  heading.setAttribute('part', 'micaforge-widget-title');
  heading.textContent = 'EU MiCA (2023/1114) & TFR (2023/1113) Live Posture';

  const statusLine = document.createElement('div');
  statusLine.setAttribute('part', 'micaforge-widget-status');
  statusLine.textContent = 'Loading live MiCA compliance posture...';

  const metaLine = document.createElement('small');
  metaLine.setAttribute('part', 'micaforge-widget-meta');
  metaLine.textContent = '';

  container.appendChild(heading);
  container.appendChild(statusLine);
  container.appendChild(metaLine);
  shadow.appendChild(container);

  const endpoint = `${String(rawBaseUrl).replace(/\/+$/, '')}/api/public/posture`;
  fetch(endpoint)
    .then((res) => {
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      return res.json();
    })
    .then((data) => {
      const freezeTag = data.supervisoryFreeze ? ' · SUPERVISORY FREEZE ACTIVE' : '';
      statusLine.textContent =
        `${data.passingCasps}/${data.totalCasps} CASPs PASS (${data.postureScorePct}%) · ` +
        `${data.compliantReserves}/${data.totalReserves} EMT/ART Reserves 1:1 Compliant${freezeTag}`;
      metaLine.textContent = data.latestRadarAt
        ? `Last MCAP1 Radar: ${data.latestRadarAt}`
        : `${data.product || 'MiCAForge'} · ${data.regulation || 'EU 2023/1114'}`;
    })
    .catch(() => {
      statusLine.textContent = 'MiCA posture telemetry unavailable';
    });
})();
