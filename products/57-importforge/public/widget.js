(function () {
  'use strict';

  const currentScript = document.currentScript;
  const serverBase = (currentScript && currentScript.getAttribute('data-server')) || window.location.origin;
  const portalSlug = (currentScript && currentScript.getAttribute('data-portal')) || 'acme-crm-onboarding';

  const host = document.createElement('div');
  host.setAttribute('data-importforge-widget', 'true');
  const shadow = host.attachShadow({ mode: 'open' });

  const style = document.createElement('style');
  style.textContent = [
    '.if-card{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;display:inline-flex;align-items:center;gap:12px;padding:10px 14px;border-radius:10px;background:#0f172a;color:#e2e8f0;border:1px solid #24324a;font-size:13px;}',
    '.if-dot{width:10px;height:10px;border-radius:50%;background:#22c55e;flex-shrink:0;}',
    '.if-dot.frozen{background:#ef4444;}',
    '.if-btn{background:#0284c7;color:#fff;text-decoration:none;padding:6px 10px;border-radius:6px;font-weight:600;font-size:12px;}',
    '.if-meta{color:#94a3b8;font-size:11px;display:block;}',
  ].join('');
  shadow.appendChild(style);

  const card = document.createElement('div');
  card.className = 'if-card';

  const dot = document.createElement('span');
  dot.className = 'if-dot';
  card.appendChild(dot);

  const info = document.createElement('div');
  const title = document.createElement('strong');
  title.textContent = 'ImportForge Customer Data Importer';
  const meta = document.createElement('span');
  meta.className = 'if-meta';
  meta.textContent = 'Loading import readiness...';
  info.appendChild(title);
  info.appendChild(meta);
  card.appendChild(info);

  const link = document.createElement('a');
  link.className = 'if-btn';
  link.href = `${serverBase.replace(/\/+$/, '')}/portal/${encodeURIComponent(portalSlug)}`;
  link.target = '_blank';
  link.rel = 'noopener noreferrer';
  link.textContent = 'Open Importer';
  card.appendChild(link);

  shadow.appendChild(card);

  if (currentScript && currentScript.parentNode) {
    currentScript.parentNode.insertBefore(host, currentScript.nextSibling);
  } else if (document.body) {
    document.body.appendChild(host);
  }

  fetch(`${serverBase.replace(/\/+$/, '')}/api/public/summary`)
    .then((r) => r.json())
    .then((data) => {
      if (data.frozen) dot.classList.add('frozen');
      meta.textContent = `Grade ${data.grade || 'A'} (${data.postureScore ?? 100}/100) · ${data.blueprintCount ?? 0} blueprints · ${data.totalCommittedRows ?? 0} rows imported`;
    })
    .catch(() => {
      meta.textContent = 'Self-hosted CSV/JSON onboarding ready';
    });
})();
