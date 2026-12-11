'use strict';

(function () {
  const script = document.currentScript;
  const projectCode = (script && script.getAttribute('data-project')) || 'SOLAR-CA-250MW';
  const baseUrl = (script && script.getAttribute('data-base-url')) || '';

  const host = document.createElement('div');
  host.setAttribute('data-prevailforge-widget', projectCode);
  if (script && script.parentNode) {
    script.parentNode.insertBefore(host, script.nextSibling);
  } else {
    document.body.appendChild(host);
  }

  const shadow = host.attachShadow({ mode: 'open' });
  const wrapper = document.createElement('div');
  wrapper.style.fontFamily = 'system-ui, -apple-system, sans-serif';
  wrapper.style.border = '1px solid #334155';
  wrapper.style.borderRadius = '8px';
  wrapper.style.padding = '10px 14px';
  wrapper.style.background = '#0f172a';
  wrapper.style.color = '#f8fafc';
  wrapper.style.fontSize = '12px';
  wrapper.style.display = 'inline-flex';
  wrapper.style.alignItems = 'center';
  wrapper.style.gap = '10px';

  const statusText = document.createElement('span');
  statusText.textContent = `PrevailForge: Checking ${projectCode}...`;
  wrapper.appendChild(statusText);
  shadow.appendChild(wrapper);

  fetch(`${baseUrl}/api/public/posture/${encodeURIComponent(projectCode)}`)
    .then((r) => r.json())
    .then((data) => {
      if (data.error) {
        statusText.textContent = `PrevailForge [${projectCode}]: Unavailable`;
        return;
      }
      const ratio = `${(Number(data.apprenticeRatioBps || 0) / 100).toFixed(1)}%`;
      statusText.textContent = `PrevailForge [${data.projectCode}] ${data.gateDecision} | IRA Ratio ${ratio} | Certified WH-347s: ${data.certifiedPayrolls}`;
    })
    .catch(() => {
      statusText.textContent = `PrevailForge [${projectCode}]: Offline`;
    });
})();
