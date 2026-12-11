'use strict';

// 1-Line Embeddable Shadow-DOM Chemical Plant CFATS / EPA RMP / IEC 61511 SIS Posture Badge
// Usage: <script src="https://chemsec.example.com/widget.js" data-target="#chemsec-badge"></script>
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
    '.cs-badge{font-family:system-ui,sans-serif;display:inline-flex;align-items:center;gap:10px;padding:10px 14px;border-radius:10px;background:#090c12;color:#f1f5f9;border:1px solid rgba(245,158,11,.45);font-size:12px}' +
    '.cs-dot{width:10px;height:10px;border-radius:50%;background:#10b981}' +
    '.cs-sub{color:#94a3b8;font-size:11px}';

  const badge = document.createElement('div');
  badge.className = 'cs-badge';
  const dot = document.createElement('span');
  dot.className = 'cs-dot';
  const body = document.createElement('div');
  const strong = document.createElement('strong');
  strong.textContent = 'ChemSecForge DHS CFATS / EPA RMP / IEC 61511';
  const stat = document.createElement('div');
  stat.className = 'cs-sub';
  stat.textContent = 'Loading chemical plant OT posture...';
  body.append(strong, stat);
  badge.append(dot, body);
  shadow.append(style, badge);

  fetch(`${origin}/api/public/posture`)
    .then((r) => r.json())
    .then((d) => {
      stat.textContent = `${d.facilitiesPassed}/${d.totalFacilities} Plants Cleared • ${d.totalSisAssets} IEC 61511 SIS/OT Assets Tracked`;
    })
    .catch(() => {
      stat.textContent = 'Posture telemetry unavailable';
    });
})();
