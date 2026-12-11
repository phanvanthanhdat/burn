'use strict';

// 1-Line Embeddable Shadow-DOM Telecom Carrier UK TSA / EU 5G / BGP RPKI Posture Badge
// Usage: <script src="https://telcosec.example.com/widget.js" data-target="#telcosec-badge"></script>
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
    '.ts-badge{font-family:system-ui,sans-serif;display:inline-flex;align-items:center;gap:10px;padding:10px 14px;border-radius:10px;background:#070b14;color:#f1f5f9;border:1px solid rgba(56,189,248,.45);font-size:12px}' +
    '.ts-dot{width:10px;height:10px;border-radius:50%;background:#10b981}' +
    '.ts-sub{color:#94a3b8;font-size:11px}';

  const badge = document.createElement('div');
  badge.className = 'ts-badge';
  const dot = document.createElement('span');
  dot.className = 'ts-dot';
  const body = document.createElement('div');
  const strong = document.createElement('strong');
  strong.textContent = 'TelcoSecForge UK TSA / EU 5G / BGP RPKI';
  const stat = document.createElement('div');
  stat.className = 'ts-sub';
  stat.textContent = 'Loading carrier telecom posture...';
  body.append(strong, stat);
  badge.append(dot, body);
  shadow.append(style, badge);

  fetch(`${origin}/api/public/posture`)
    .then((r) => r.json())
    .then((d) => {
      stat.textContent = `${d.networksPassed}/${d.totalNetworks} Carrier Networks Cleared • ${d.totalNetworkNodes} 5GC/BGP/Signaling Nodes Tracked`;
    })
    .catch(() => {
      stat.textContent = 'Posture telemetry unavailable';
    });
})();
