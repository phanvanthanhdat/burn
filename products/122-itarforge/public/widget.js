'use strict';

// 1-Line Embeddable Shadow-DOM US ITAR / EAR Posture Badge
(function () {
  const script = document.currentScript;
  const origin = script ? new URL(script.src, window.location.href).origin : window.location.origin;
  const targetSelector = script && script.getAttribute('data-target');
  const host = targetSelector ? document.querySelector(targetSelector) : document.createElement('div');
  if (!targetSelector && script && script.parentNode) script.parentNode.insertBefore(host, script.nextSibling);
  if (!host) return;

  const shadow = host.attachShadow({ mode: 'open' });
  const style = document.createElement('style');
  style.textContent = '.it-badge{font-family:system-ui,sans-serif;display:inline-flex;align-items:center;gap:10px;padding:10px 14px;border-radius:10px;background:#080c14;color:#f1f5f9;border:1px solid rgba(129,140,248,.45);font-size:12px}.it-dot{width:10px;height:10px;border-radius:50%;background:#10b981}.it-sub{color:#94a3b8;font-size:11px}';
  const badge = document.createElement('div'); badge.className = 'it-badge';
  const dot = document.createElement('span'); dot.className = 'it-dot';
  const body = document.createElement('div');
  const strong = document.createElement('strong'); strong.textContent = 'ITARForge US ITAR / EAR TCP Compliance';
  const stat = document.createElement('div'); stat.className = 'it-sub'; stat.textContent = 'Loading export posture...';
  body.append(strong, stat); badge.append(dot, body); shadow.append(style, badge);

  fetch(`${origin}/api/public/posture`)
    .then((r) => r.json())
    .then((d) => { stat.textContent = `${d.programsPassed}/${d.totalPrograms} Export Programs Cleared • ${d.totalEnclaves} US Sovereign Enclaves`; })
    .catch(() => { stat.textContent = 'Export posture telemetry unavailable'; });
})();
