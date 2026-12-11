(function () {
  'use strict';
  const script = document.currentScript;
  const entityId = (script && script.getAttribute('data-entity')) || 'ent_us_hq';
  const baseUrl = (script && script.getAttribute('data-url')) || (script ? new URL(script.src).origin : '');

  const host = document.createElement('div');
  host.setAttribute('data-coiforge-widget', entityId);
  const shadow = host.attachShadow({ mode: 'open' });

  const style = document.createElement('style');
  style.textContent = [
    '.coi-badge{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;display:inline-flex;align-items:center;gap:10px;background:#080d1a;color:#e8eefc;border:1px solid #233354;border-radius:10px;padding:8px 14px;font-size:12px;}',
    '.coi-dot{width:9px;height:9px;border-radius:50%;background:#10b981;}',
    '.coi-dot.warn{background:#f59e0b;}',
    '.coi-dot.bad{background:#ef4444;}',
    '.coi-meta{color:#93a6cb;font-size:11px;}',
  ].join('');
  shadow.appendChild(style);

  const box = document.createElement('div');
  box.className = 'coi-badge';
  box.textContent = 'Loading COIForge vendor insurance posture...';
  shadow.appendChild(box);

  if (script && script.parentNode) {
    script.parentNode.insertBefore(host, script.nextSibling);
  } else {
    document.body.appendChild(host);
  }

  fetch(`${baseUrl}/api/widget/posture?entityId=${encodeURIComponent(entityId)}`)
    .then((r) => r.json())
    .then((data) => {
      box.textContent = '';
      const dot = document.createElement('span');
      dot.className =
        data.status === 'ACTION_REQUIRED'
          ? 'coi-dot bad'
          : data.status === 'EXPIRING_SOON'
            ? 'coi-dot warn'
            : 'coi-dot';
      const label = document.createElement('strong');
      label.textContent = `COIForge ACORD 25: ${data.status}`;
      const meta = document.createElement('span');
      meta.className = 'coi-meta';
      const pct = (Number(data.complianceRateBps || 0) / 100).toFixed(1);
      meta.textContent = `${pct}% Compliant | ${data.compliantCount}/${data.vendorCount} Vendors | Gap ${data.uninsuredExposureFormatted}`;
      box.appendChild(dot);
      box.appendChild(label);
      box.appendChild(meta);
    })
    .catch(() => {
      box.textContent = 'COIForge posture unavailable';
    });
})();
