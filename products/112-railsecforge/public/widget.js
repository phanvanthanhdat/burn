'use strict';

// 1-Line Embeddable Shadow-DOM Railway OT Cyber Posture Badge
// Usage: <script src="https://railsec.example.com/widget.js" data-target="#railsec-badge"></script>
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
    '.rs-badge{font-family:system-ui,sans-serif;display:inline-flex;align-items:center;gap:10px;padding:10px 14px;border-radius:10px;background:#080d17;color:#eef2ff;border:1px solid rgba(245,158,11,.38);font-size:12px}' +
    '.rs-dot{width:10px;height:10px;border-radius:50%;background:#10b981}' +
    '.rs-sub{color:#94a3b8;font-size:11px}';

  const badge = document.createElement('div');
  badge.className = 'rs-badge';
  const dot = document.createElement('span');
  dot.className = 'rs-dot';
  const body = document.createElement('div');
  const strong = document.createElement('strong');
  strong.textContent = 'RailSecForge TS 50701 / IEC 62443';
  const stat = document.createElement('div');
  stat.className = 'rs-sub';
  stat.textContent = 'Loading corridor posture...';
  body.append(strong, stat);
  badge.append(dot, body);
  shadow.append(style, badge);

  fetch(`${origin}/api/public/posture`)
    .then((r) => r.json())
    .then((d) => {
      stat.textContent = `${d.sucsPassed}/${d.totalSucs} Rail SuCs ISA-Cleared • ${d.totalZones} IEC 62443 Zones Tracked`;
    })
    .catch(() => {
      stat.textContent = 'Posture telemetry unavailable';
    });
})();
