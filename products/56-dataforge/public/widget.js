'use strict';

(() => {
  const script = document.currentScript;
  if (!script) return;
  const server = (script.getAttribute('data-server') || window.location.origin).replace(/\/+$/, '');
  const host = document.createElement('div');
  const shadow = host.attachShadow({ mode: 'open' });

  const styleSheetEl = document.createElement('style');
  styleSheetEl.textContent = `
    .df-badge {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 6px 12px;
      border-radius: 999px;
      background: #0f172a;
      color: #e2e8f0;
      border: 1px solid #334155;
      font-size: 12px;
      font-weight: 600;
    }
    .df-dot {
      width: 8px;
      height: 8px;
      border-radius: 50%;
      background: #22c55e;
    }
    .df-dot.fail { background: #ef4444; }
  `;

  const badge = document.createElement('div');
  badge.className = 'df-badge';
  const dot = document.createElement('span');
  dot.className = 'df-dot';
  const label = document.createElement('span');
  label.textContent = 'DataForge: Checking data health...';
  badge.appendChild(dot);
  badge.appendChild(label);

  shadow.appendChild(styleSheetEl);
  shadow.appendChild(badge);
  script.parentNode.insertBefore(host, script.nextSibling);

  fetch(`${server}/api/public/summary`)
    .then((r) => r.json())
    .then((data) => {
      const failing = Number(data.failingCount || 0);
      dot.className = failing > 0 || data.frozen ? 'df-dot fail' : 'df-dot';
      label.textContent = data.frozen
        ? `DataForge: FROZEN (${data.avgHealthScore}%)`
        : `DataForge: ${data.healthyCount}/${data.totalContracts} Healthy · ${data.avgHealthScore}% SLA`;
    })
    .catch(() => {
      dot.className = 'df-dot fail';
      label.textContent = 'DataForge: Status unavailable';
    });
})();
