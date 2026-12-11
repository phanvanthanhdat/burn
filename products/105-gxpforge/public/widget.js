'use strict';

(() => {
  const script = document.currentScript;
  if (!script) return;
  const baseUrl = (script.getAttribute('data-base-url') || '').replace(/\/+$/, '');
  const systemId = script.getAttribute('data-system-id') || '';

  const host = document.createElement('div');
  script.parentNode.insertBefore(host, script.nextSibling);
  const shadow = host.attachShadow({ mode: 'open' });

  const style = document.createElement('style');
  style.textContent =
    '.gxp-pill{display:inline-flex;align-items:center;gap:8px;padding:7px 13px;border-radius:999px;' +
    'font-family:-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif;font-size:12px;font-weight:600;' +
    'background:#0f172a;color:#e2e8f0;border:1px solid #334155;}' +
    '.dot{width:8px;height:8px;border-radius:50%;background:#94a3b8;}' +
    '.pass .dot{background:#22c55e;}.blocked .dot{background:#ef4444;}';

  const pill = document.createElement('span');
  pill.className = 'gxp-pill';
  const dot = document.createElement('span');
  dot.className = 'dot';
  const label = document.createElement('span');
  label.textContent = 'GxPForge: Checking 21 CFR Part 11 posture...';
  pill.appendChild(dot);
  pill.appendChild(label);
  shadow.appendChild(style);
  shadow.appendChild(pill);

  const query = systemId ? `?systemId=${encodeURIComponent(systemId)}` : '';
  fetch(`${baseUrl}/api/public/posture${query}`)
    .then((r) => r.json())
    .then((data) => {
      if (data.decision === 'PASS') {
        pill.classList.add('pass');
        label.textContent = `GxP Validated (${data.gxpDomain} ${data.gampCategory}) • ALCOA+ ${data.alcoaScorePct}%`;
      } else {
        pill.classList.add('blocked');
        label.textContent = `GxP Validation Pending (${data.systemName || 'System'}) • ALCOA+ ${data.alcoaScorePct || '0.00'}%`;
      }
    })
    .catch(() => {
      label.textContent = 'GxPForge Posture Unavailable';
    });
})();
