'use strict';

(function initPSRForgePostureWidget() {
  const scriptEl = document.currentScript;
  const rawBaseUrl =
    (scriptEl && (scriptEl.getAttribute('data-base-url') || scriptEl.getAttribute('data-url'))) ||
    window.location.origin;
  const mountId = (scriptEl && scriptEl.getAttribute('data-mount')) || 'psrforge-posture-widget';

  let host = document.getElementById(mountId);
  if (!host) {
    host = document.createElement('div');
    host.id = mountId;
    document.body.appendChild(host);
  }
  const shadow = host.attachShadow({ mode: 'open' });

  const container = document.createElement('div');
  container.setAttribute('part', 'psrforge-widget');

  const heading = document.createElement('strong');
  heading.setAttribute('part', 'psrforge-widget-title');
  heading.textContent = 'EU IPR (2024/886) VoP & 10s SEPA Instant Live Posture';

  const statusLine = document.createElement('div');
  statusLine.setAttribute('part', 'psrforge-widget-status');
  statusLine.textContent = 'Loading live EU IPR & PSD3/PSR compliance posture...';

  const metaLine = document.createElement('small');
  metaLine.setAttribute('part', 'psrforge-widget-meta');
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
      const freezeTag = data.supervisoryFreeze ? ' · EBA SUPERVISORY FREEZE ACTIVE' : '';
      statusLine.textContent =
        `${data.passingPsps}/${data.totalPsps} PSPs PASS (${data.postureScorePct}%) · ` +
        `VoP SLA ${data.vopSlaCompliantPct}% · 10s SCT Inst ${data.sctInst10sSlaPct}%${freezeTag}`;
      metaLine.textContent = data.latestRadarAt
        ? `Last PSPR1 Radar: ${data.latestRadarAt}`
        : `${data.product || 'PSRForge'} · ${data.regulation || 'EU 2024/886'}`;
    })
    .catch(() => {
      statusLine.textContent = 'PSRForge posture telemetry unavailable';
    });
})();
