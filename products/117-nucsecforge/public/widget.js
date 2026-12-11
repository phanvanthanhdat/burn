'use strict';

// 1-Line Embeddable Shadow-DOM Nuclear Cyber Security Plan (NRC 10 CFR 73.54 / IAEA NSS-17) Posture Badge
// Usage: <script src="https://nucsec.example.com/widget.js" data-target="#nucsec-badge"></script>
(function () {
  const script = document.currentScript;
  const origin = script ? new URL(script.src, window.location.href).origin : window.location.origin;
  const targetSelector = script && script.getAttribute('data-target');
  const host = targetSelector ? document.querySelector(targetSelector) : document.createElement('div');
  if (!targetSelector && script && script.parentNode) {
    script.parentNode.insertBefore(host, script.nextSibling);
  }
  if (!host) return;

  const shadow = host.attachShadow({ mode: 'open' });
  const style = document.createElement('style');
  style.textContent =
    '.ns-badge{font-family:system-ui,sans-serif;display:inline-flex;align-items:center;gap:10px;padding:10px 14px;border-radius:10px;background:#050910;color:#f1f5f9;border:1px solid rgba(34,211,238,.45);font-size:12px}' +
    '.ns-dot{width:10px;height:10px;border-radius:50%;background:#10b981}' +
    '.ns-sub{color:#94a3b8;font-size:11px}';

  const badge = document.createElement('div');
  badge.className = 'ns-badge';
  const dot = document.createElement('span');
  dot.className = 'ns-dot';
  const body = document.createElement('div');
  const strong = document.createElement('strong');
  strong.textContent = 'NucSecForge NRC 10 CFR 73.54 / IAEA NSS-17';
  const stat = document.createElement('div');
  stat.className = 'ns-sub';
  stat.textContent = 'Loading nuclear cyber security posture...';
  body.append(strong, stat);
  badge.append(dot, body);
  shadow.append(style, badge);

  fetch(`${origin}/api/public/posture`)
    .then((r) => r.json())
    .then((d) => {
      stat.textContent = `${d.facilitiesPassed}/${d.totalFacilities} Nuclear Sites Cleared • ${d.totalCdaAssets} CDAs • ${d.totalReactorUnits} Reactor Units`;
    })
    .catch(() => {
      stat.textContent = 'Nuclear posture telemetry unavailable';
    });
})();
