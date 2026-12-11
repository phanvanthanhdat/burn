(function () {
  'use strict';
  const script = document.currentScript;
  const entityId = (script && script.getAttribute('data-entity')) || 'ent_us_hq';
  const baseUrl = (script && script.getAttribute('data-url')) || (script ? new URL(script.src).origin : '');
  const host = document.createElement('div');
  host.setAttribute('data-treasuryforge-widget', entityId);
  const shadow = host.attachShadow({ mode: 'open' });

  const style = document.createElement('style');
  style.textContent = [
    '.tf-badge{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;display:inline-flex;align-items:center;gap:10px;background:#0f172a;color:#e2e8f0;border:1px solid #334155;border-radius:10px;padding:8px 14px;font-size:12px;}',
    '.tf-dot{width:9px;height:9px;border-radius:50%;background:#22c55e;}',
    '.tf-dot.warn{background:#f59e0b;}',
    '.tf-dot.bad{background:#ef4444;}',
    '.tf-meta{color:#94a3b8;font-size:11px;}',
  ].join('');
  shadow.appendChild(style);

  const box = document.createElement('div');
  box.className = 'tf-badge';
  box.textContent = 'Loading TreasuryForge posture...';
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
        data.covenantStatus === 'BREACH'
          ? 'tf-dot bad'
          : data.covenantStatus === 'WATCH'
            ? 'tf-dot warn'
            : 'tf-dot';
      const label = document.createElement('strong');
      label.textContent = `TreasuryForge: ${data.covenantStatus}`;
      const meta = document.createElement('span');
      meta.className = 'tf-meta';
      const pct = (Number(data.insuredRatioBps || 0) / 100).toFixed(1);
      const rw = Number(data.runwayMonths) >= 999 ? 'Default Alive' : `${data.runwayMonths} mo runway`;
      meta.textContent = `${pct}% Insured/Sovereign | ${rw}`;
      box.appendChild(dot);
      box.appendChild(label);
      box.appendChild(meta);
    })
    .catch(() => {
      box.textContent = 'TreasuryForge posture unavailable';
    });
})();
