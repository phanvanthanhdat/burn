'use strict';

// 1-Line Embeddable Shadow-DOM Pipeline SCADA Cyber Posture Badge
// Usage: <script src="https://pipesec.example.com/widget.js" data-target="#pipesec-badge"></script>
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
    '.ps-badge{font-family:system-ui,sans-serif;display:inline-flex;align-items:center;gap:10px;padding:10px 14px;border-radius:10px;background:#070c14;color:#eef2ff;border:1px solid rgba(245,158,11,.42);font-size:12px}' +
    '.ps-dot{width:10px;height:10px;border-radius:50%;background:#10b981}' +
    '.ps-sub{color:#94a3b8;font-size:11px}';

  const badge = document.createElement('div');
  badge.className = 'ps-badge';
  const dot = document.createElement('span');
  dot.className = 'ps-dot';
  const body = document.createElement('div');
  const strong = document.createElement('strong');
  strong.textContent = 'PipeSecForge TSA SD-02E / API 1164';
  const stat = document.createElement('div');
  stat.className = 'ps-sub';
  stat.textContent = 'Loading pipeline posture...';
  body.append(strong, stat);
  badge.append(dot, body);
  shadow.append(style, badge);

  fetch(`${origin}/api/public/posture`)
    .then((r) => r.json())
    .then((d) => {
      stat.textContent = `${d.corridorsPassed}/${d.totalCorridors} Corridors TSA-Cleared • ${d.totalCcsSystems} Critical Cyber Systems Tracked`;
    })
    .catch(() => {
      stat.textContent = 'Posture telemetry unavailable';
    });
})();
