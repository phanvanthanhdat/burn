'use strict';

(function initCertForgeWidget() {
  const script = document.currentScript;
  if (!script) return;
  const server = (script.getAttribute('data-server') || window.location.origin).replace(/\/+$/, '');
  const theme = script.getAttribute('data-theme') === 'light' ? 'light' : 'dark';

  const host = document.createElement('div');
  script.parentNode.insertBefore(host, script.nextSibling);
  const shadow = host.attachShadow({ mode: 'open' });

  const bg = theme === 'light' ? '#ffffff' : '#0f172a';
  const fg = theme === 'light' ? '#0f172a' : '#e2e8f0';
  const border = theme === 'light' ? '#cbd5e1' : '#1e293b';

  const style = document.createElement('style');
  style.textContent = `
    .cf-badge {
      display: inline-flex; align-items: center; gap: 10px;
      padding: 8px 14px; border-radius: 10px;
      background: ${bg}; color: ${fg}; border: 1px solid ${border};
      font-family: system-ui, -apple-system, sans-serif; font-size: 13px;
    }
    .cf-dot { width: 10px; height: 10px; border-radius: 50%; background: #10b981; }
    .cf-dot.warn { background: #f59e0b; }
    .cf-dot.err { background: #ef4444; }
    .cf-meta { font-size: 11px; opacity: 0.78; }
  `;

  const box = document.createElement('div');
  box.className = 'cf-badge';
  box.textContent = 'CertForge PKI: Loading...';
  shadow.appendChild(style);
  shadow.appendChild(box);

  fetch(`${server}/api/public/posture`)
    .then((r) => r.json())
    .then((d) => {
      box.textContent = '';
      const dot = document.createElement('span');
      dot.className = `cf-dot${d.expiredCount > 0 ? ' err' : (d.readinessScore < 85 ? ' warn' : '')}`;
      const wrap = document.createElement('div');
      const title = document.createElement('div');
      title.textContent = `PKI Trust: ${d.readinessScore}% (Grade ${d.grade})`;
      const meta = document.createElement('div');
      meta.className = 'cf-meta';
      meta.textContent = `${d.monitoredCertificates} certs monitored • ${d.expiredCount} expired • Audit ${d.auditChainVerified ? 'Verified' : 'Alert'}`;
      wrap.appendChild(title);
      wrap.appendChild(meta);
      box.appendChild(dot);
      box.appendChild(wrap);
    })
    .catch(() => {
      box.textContent = 'CertForge PKI: Offline';
    });
})();
