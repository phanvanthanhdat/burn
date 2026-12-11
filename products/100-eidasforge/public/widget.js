'use strict';

(function initEidasForgePostureWidget() {
  const scriptEl = document.currentScript;
  const rawBaseUrl =
    (scriptEl && (scriptEl.getAttribute('data-base-url') || scriptEl.getAttribute('data-url'))) ||
    window.location.origin;
  const mountId = (scriptEl && scriptEl.getAttribute('data-mount')) || 'eidasforge-posture-widget';

  let host = document.getElementById(mountId);
  if (!host) {
    host = document.createElement('div');
    host.id = mountId;
    document.body.appendChild(host);
  }
  const shadow = host.attachShadow({ mode: 'open' });

  const container = document.createElement('div');
  container.setAttribute('part', 'eidasforge-widget');

  const heading = document.createElement('strong');
  heading.setAttribute('part', 'eidasforge-widget-title');
  heading.textContent = 'EU eIDAS 2.0 (2024/1183) EUDI Wallet & QTSP Live Posture';

  const statusLine = document.createElement('div');
  statusLine.setAttribute('part', 'eidasforge-widget-status');
  statusLine.textContent = 'Loading live EU eIDAS 2.0 compliance posture...';

  const metaLine = document.createElement('small');
  metaLine.setAttribute('part', 'eidasforge-widget-meta');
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
        `${data.passingRps}/${data.totalRps} RPs PASS (${data.postureScorePct}%) · ` +
        `QTSPs ${data.compliantQtsps}/${data.totalQtsps} · Wallet Verif ${data.verificationPassPct}%${freezeTag}`;
      metaLine.textContent = data.latestRadarAt
        ? `Last EDPR1 Radar: ${data.latestRadarAt}`
        : `${data.product || 'eIDASForge'} · ${data.regulation || 'EU 2024/1183'}`;
    })
    .catch(() => {
      statusLine.textContent = 'eIDASForge posture telemetry unavailable';
    });
})();
