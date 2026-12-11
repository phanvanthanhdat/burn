'use strict';

// 1-Line Embeddable Shadow-DOM Water Utility Cyber Posture Badge
// Usage: <script src="https://watersec.example.com/widget.js" data-target="#watersec-badge"></script>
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
    '.ws-badge{font-family:system-ui,sans-serif;display:inline-flex;align-items:center;gap:10px;padding:10px 14px;border-radius:10px;background:#040b14;color:#e2e8f0;border:1px solid rgba(6,182,212,.45);font-size:12px}' +
    '.ws-dot{width:10px;height:10px;border-radius:50%;background:#10b981}' +
    '.ws-sub{color:#94a3b8;font-size:11px}';

  const badge = document.createElement('div');
  badge.className = 'ws-badge';
  const dot = document.createElement('span');
  dot.className = 'ws-dot';
  const body = document.createElement('div');
  const strong = document.createElement('strong');
  strong.textContent = 'WaterSecForge EPA AWIA §2013 / SDWA';
  const stat = document.createElement('div');
  stat.className = 'ws-sub';
  stat.textContent = 'Loading water utility posture...';
  body.append(strong, stat);
  badge.append(dot, body);
  shadow.append(style, badge);

  fetch(`${origin}/api/public/posture`)
    .then((r) => r.json())
    .then((d) => {
      stat.textContent = `${d.utilitiesPassed}/${d.totalUtilities} Utilities EPA-Cleared • ${d.totalOtAssets} Chemical-Dosing & OT Assets Tracked`;
    })
    .catch(() => {
      stat.textContent = 'Posture telemetry unavailable';
    });
})();
