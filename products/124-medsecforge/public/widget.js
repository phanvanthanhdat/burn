'use strict';

// 1-Line Embeddable Shadow-DOM FDA §524B & EU MDR Medical Device Cybersecurity Posture Badge
(function () {
  const script = document.currentScript;
  const origin = script ? new URL(script.src, window.location.href).origin : window.location.origin;
  const targetSelector = script && script.getAttribute('data-target');
  const host = targetSelector ? document.querySelector(targetSelector) : document.createElement('div');
  if (!targetSelector && script && script.parentNode) script.parentNode.insertBefore(host, script.nextSibling);
  if (!host) return;

  const shadow = host.attachShadow({ mode: 'open' });
  const style = document.createElement('style');
  style.textContent = '.ms-badge{font-family:system-ui,sans-serif;display:inline-flex;align-items:center;gap:10px;padding:10px 14px;border-radius:10px;background:#071118;color:#ecfeff;border:1px solid rgba(45,212,191,.45);font-size:12px}.ms-dot{width:10px;height:10px;border-radius:50%;background:#10b981}.ms-sub{color:#94a3b8;font-size:11px}';
  const badge = document.createElement('div'); badge.className = 'ms-badge';
  const dot = document.createElement('span'); dot.className = 'ms-dot';
  const body = document.createElement('div');
  const strong = document.createElement('strong'); strong.textContent = 'MedSecForge FDA §524B & EU MDR Cyber Posture';
  const stat = document.createElement('div'); stat.className = 'ms-sub'; stat.textContent = 'Loading clinical cyber posture...';
  body.append(strong, stat); badge.append(dot, body); shadow.append(style, badge);

  fetch(`${origin}/api/public/posture`)
    .then((r) => r.json())
    .then((d) => { stat.textContent = `${d.deviceLinesPassed}/${d.totalDeviceLines} Device Lines Cleared • ${d.totalIomtNodes} Segmented IoMT Nodes`; })
    .catch(() => { stat.textContent = 'Clinical cyber posture telemetry unavailable'; });
})();
