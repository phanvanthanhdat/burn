'use strict';

(function () {
  const scriptEl = document.currentScript;
  const baseUrl = (scriptEl && scriptEl.getAttribute('data-api-base')) || window.location.origin;
  const mountId = (scriptEl && scriptEl.getAttribute('data-mount')) || 'commishforge-widget';

  function renderBadge(host, summary) {
    const shadow = host.shadowRoot || host.attachShadow({ mode: 'open' });
    shadow.replaceChildren();
    const style = document.createElement('style');
    style.textContent = [
      ':host { display: inline-block; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }',
      '.cf-pill { display: inline-flex; align-items: center; gap: 10px; padding: 8px 14px; border-radius: 999px; background: #0f172a; color: #e2e8f0; border: 1px solid #334155; font-size: 12px; }',
      '.cf-dot { width: 8px; height: 8px; border-radius: 50%; background: #22c55e; }',
      '.cf-dot-block { background: #ef4444; }'
    ].join('\n');

    const pill = document.createElement('div');
    pill.className = 'cf-pill';
    const dot = document.createElement('span');
    dot.className = summary.payrollGateDecision === 'BLOCK' ? 'cf-dot cf-dot-block' : 'cf-dot';
    const text = document.createElement('span');
    text.textContent = summary.companyName + ' | Payroll Gate: ' + summary.payrollGateDecision + ' | ASC 606: ' + (summary.asc606Balanced ? 'BALANCED' : 'DRIFT');
    pill.append(dot, text);
    shadow.append(style, pill);
  }

  let host = document.getElementById(mountId);
  if (!host) {
    host = document.createElement('div');
    host.id = mountId;
    document.body.appendChild(host);
  }

  fetch(baseUrl.replace(/\/$/, '') + '/api/public/summary')
    .then((r) => r.json())
    .then((summary) => renderBadge(host, summary))
    .catch(() => {
      renderBadge(host, {
        companyName: 'CommishForge',
        payrollGateDecision: 'UNKNOWN',
        asc606Balanced: false
      });
    });
})();
