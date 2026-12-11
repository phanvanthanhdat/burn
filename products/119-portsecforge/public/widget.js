'use strict';

// 1-Line Embeddable Shadow-DOM Maritime Port USCG MTSA / MARSEC 105-4 / EU NIS2 Posture Badge
// Usage: <script src="https://portsec.example.com/widget.js" data-target="#portsec-badge"></script>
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
    '.ps-badge{font-family:system-ui,sans-serif;display:inline-flex;align-items:center;gap:10px;padding:10px 14px;border-radius:10px;background:#070d17;color:#f1f5f9;border:1px solid rgba(56,189,248,.45);font-size:12px}' +
    '.ps-dot{width:10px;height:10px;border-radius:50%;background:#10b981}' +
    '.ps-sub{color:#94a3b8;font-size:11px}';

  const badge = document.createElement('div');
  badge.className = 'ps-badge';
  const dot = document.createElement('span');
  dot.className = 'ps-dot';
  const body = document.createElement('div');
  const strong = document.createElement('strong');
  strong.textContent = 'PortSecForge USCG MTSA / MARSEC 105-4 / EU NIS2';
  const stat = document.createElement('div');
  stat.className = 'ps-sub';
  stat.textContent = 'Loading maritime port posture...';
  body.append(strong, stat);
  badge.append(dot, body);
  shadow.append(style, badge);

  fetch(`${origin}/api/public/posture`)
    .then((r) => r.json())
    .then((d) => {
      stat.textContent = `${d.terminalsPassed}/${d.totalTerminals} Terminals Cleared • ${d.totalOtAssets} STS Crane/TOS OT Assets Tracked`;
    })
    .catch(() => {
      stat.textContent = 'Port posture telemetry unavailable';
    });
})();
