(function () {
  'use strict';

  const scriptEl = document.currentScript;
  const server = ((scriptEl && scriptEl.dataset.server) || window.location.origin).replace(/\/+$/, '');
  const theme = (scriptEl && scriptEl.dataset.theme) || 'dark';

  const host = document.createElement('div');
  host.setAttribute('data-aigovforge-widget', '1');
  if (scriptEl && scriptEl.parentNode) {
    scriptEl.parentNode.insertBefore(host, scriptEl.nextSibling);
  } else {
    document.body.appendChild(host);
  }

  const shadow = host.attachShadow({ mode: 'open' });
  const isDark = theme !== 'light';

  const style = document.createElement('style');
  style.textContent = `
    .ag-badge {
      display: inline-flex;
      align-items: center;
      gap: 10px;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: ${isDark ? '#0f172a' : '#f8fafc'};
      color: ${isDark ? '#e2e8f0' : '#0f172a'};
      border: 1px solid ${isDark ? '#334155' : '#cbd5e1'};
      border-radius: 10px;
      padding: 10px 14px;
      font-size: 13px;
      line-height: 1.35;
      box-shadow: 0 2px 10px rgba(0, 0, 0, 0.14);
    }
    .ag-pill {
      background: #10b981;
      color: #052e16;
      font-weight: 800;
      border-radius: 7px;
      padding: 4px 8px;
      font-size: 12px;
    }
    .ag-meta {
      font-size: 11px;
      opacity: 0.78;
    }
  `;
  shadow.appendChild(style);

  const box = document.createElement('div');
  box.className = 'ag-badge';
  box.textContent = 'Loading AI Governance Posture...';
  shadow.appendChild(box);

  fetch(`${server}/api/public/summary`)
    .then((r) => r.json())
    .then((data) => {
      box.textContent = '';
      const pill = document.createElement('span');
      pill.className = 'ag-pill';
      pill.textContent = `EU AI Act · Grade ${data.grade || 'A'}`;
      const info = document.createElement('div');
      const title = document.createElement('div');
      title.textContent = `${data.workspaceName || 'Verified AI Governance'} (${data.readinessScore ?? 0}% Ready)`;
      const meta = document.createElement('div');
      meta.className = 'ag-meta';
      meta.textContent = `${data.publishedSystemsCount ?? 0} Disclosed AI Systems · ${data.approvedConformityCount ?? 0} AIGF1 Certified · ISO/IEC 42001`;
      info.appendChild(title);
      info.appendChild(meta);
      box.appendChild(pill);
      box.appendChild(info);
    })
    .catch(() => {
      box.textContent = 'AI Governance Status Unavailable';
    });
})();
