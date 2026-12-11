'use strict';

(function () {
  const script = document.currentScript;
  const baseUrl = (script && script.getAttribute('data-url')) || (script ? new URL(script.src).origin : '');
  const host = document.createElement('div');
  const shadow = host.attachShadow({ mode: 'open' });

  const sheet = document.createElement('style');
  sheet.textContent = [
    '.pf-badge{font-family:-apple-system,BlinkMacSystemFont,sans-serif;display:inline-flex;align-items:center;gap:8px;padding:8px 12px;border-radius:999px;background:#0f172a;color:#e2e8f0;border:1px solid #334155;font-size:12px;font-weight:600;}',
    '.pf-dot{width:8px;height:8px;border-radius:50%;background:#22c55e;}',
    '.pf-dot.warn{background:#f59e0b;}',
  ].join('');

  const pill = document.createElement('span');
  pill.className = 'pf-badge';
  const dot = document.createElement('span');
  dot.className = 'pf-dot';
  const label = document.createElement('span');
  label.textContent = 'PayrollForge: Checking Compliance...';
  pill.append(dot, label);
  shadow.append(sheet, pill);

  if (script && script.parentNode) {
    script.parentNode.insertBefore(host, script.nextSibling);
  }

  fetch(`${baseUrl}/api/public/posture`)
    .then((r) => r.json())
    .then((data) => {
      if (data.postureScore < 100 || !data.auditChainValid) dot.classList.add('warn');
      label.textContent = `PayrollForge Verified: ${data.postureScore}% Compliant (${data.activeContractors} Contractors)`;
    })
    .catch(() => {
      dot.classList.add('warn');
      label.textContent = 'PayrollForge Posture Offline';
    });
})();
