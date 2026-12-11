'use strict';

(function () {
  const script = document.currentScript;
  const baseUrl = (script && script.getAttribute('data-base-url')) || (script ? new URL(script.src).origin : '');
  const targetId = script && script.getAttribute('data-target');
  const host = (targetId && document.getElementById(targetId)) || document.createElement('div');
  if (!host.parentNode && script && script.parentNode) {
    script.parentNode.insertBefore(host, script.nextSibling);
  }

  const shadow = host.attachShadow({ mode: 'open' });
  const style = document.createElement('style');
  style.textContent = `
    .ff-badge {
      display: inline-flex;
      align-items: center;
      gap: 10px;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #0f172a;
      color: #f8fafc;
      border: 1px solid #253554;
      border-radius: 10px;
      padding: 10px 14px;
      font-size: 12px;
      box-shadow: 0 4px 14px rgba(0, 0, 0, 0.25);
    }
    .ff-dot { width: 10px; height: 10px; border-radius: 999px; background: #10b981; flex-shrink: 0; }
    .ff-dot.warn { background: #f59e0b; }
    .ff-dot.err { background: #ef4444; }
    .ff-title { font-weight: 700; font-size: 13px; }
    .ff-meta { color: #94a3b8; font-size: 11px; margin-top: 2px; }
  `;

  const container = document.createElement('div');
  container.className = 'ff-badge';
  container.textContent = 'Loading FinOpsForge Posture...';
  shadow.appendChild(style);
  shadow.appendChild(container);

  fetch(`${baseUrl}/api/public/posture`)
    .then((r) => r.json())
    .then((data) => {
      container.textContent = '';
      const dot = document.createElement('span');
      dot.className = `ff-dot ${data.postureGrade === 'EXCELLENT' ? '' : (data.postureGrade === 'GUARDED' ? 'warn' : 'err')}`;
      const body = document.createElement('div');
      const title = document.createElement('div');
      title.className = 'ff-title';
      title.textContent = `${data.workspaceName} • FinOps ${data.postureGrade}`;
      const meta = document.createElement('div');
      meta.className = 'ff-meta';
      meta.textContent = `FOCUS 1.0 Allocation: ${data.allocationCoveragePct}% • Ed25519 Signed (${data.jwksKid})`;
      body.appendChild(title);
      body.appendChild(meta);
      container.appendChild(dot);
      container.appendChild(body);
    })
    .catch(() => {
      container.textContent = 'FinOpsForge Posture Unavailable';
    });
})();
