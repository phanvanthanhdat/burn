(function () {
  'use strict';
  const script = document.currentScript;
  const entityId = (script && script.getAttribute('data-entity')) || 'ent_us_hq';
  const period = (script && script.getAttribute('data-period')) || 'FY2026';
  const baseUrl = (script && script.getAttribute('data-url')) || (script ? new URL(script.src).origin : '');

  const host = document.createElement('div');
  host.setAttribute('data-esgforge-widget', entityId);
  const shadow = host.attachShadow({ mode: 'open' });

  const style = document.createElement('style');
  style.textContent = [
    '.esg-badge{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;display:inline-flex;align-items:center;gap:10px;background:#07110e;color:#e6f4ee;border:1px solid #1e3d33;border-radius:10px;padding:8px 14px;font-size:12px;}',
    '.esg-dot{width:9px;height:9px;border-radius:50%;background:#10b981;}',
    '.esg-dot.warn{background:#f59e0b;}',
    '.esg-dot.bad{background:#ef4444;}',
    '.esg-meta{color:#8ab3a3;font-size:11px;}',
  ].join('');
  shadow.appendChild(style);

  const box = document.createElement('div');
  box.className = 'esg-badge';
  box.textContent = 'Loading ESGForge sustainability posture...';
  shadow.appendChild(box);

  if (script && script.parentNode) {
    script.parentNode.insertBefore(host, script.nextSibling);
  } else {
    document.body.appendChild(host);
  }

  fetch(`${baseUrl}/api/widget/posture?entityId=${encodeURIComponent(entityId)}&period=${encodeURIComponent(period)}`)
    .then((r) => r.json())
    .then((data) => {
      box.textContent = '';
      const dot = document.createElement('span');
      dot.className =
        data.status === 'BLOCKED'
          ? 'esg-dot bad'
          : data.status === 'WARNING'
            ? 'esg-dot warn'
            : 'esg-dot';
      const label = document.createElement('strong');
      label.textContent = `ESGForge CSRD/S2: ${data.status}`;
      const meta = document.createElement('span');
      meta.className = 'esg-meta';
      const recPct = (Number(data.recCoverageBps || 0) / 100).toFixed(1);
      meta.textContent = `${data.totalMarketTonnes} tCO2e (Mkt) | ${recPct}% RECs | SBTi ${data.sbtiStatus}`;
      box.appendChild(dot);
      box.appendChild(label);
      box.appendChild(meta);
    })
    .catch(() => {
      box.textContent = 'ESGForge posture unavailable';
    });
})();
