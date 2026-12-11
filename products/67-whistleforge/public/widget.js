'use strict';

(function () {
  const currentScript = document.currentScript;
  const serverOrigin =
    (currentScript && currentScript.getAttribute('data-server')) ||
    (currentScript && new URL(currentScript.src).origin) ||
    window.location.origin;

  const host = document.createElement('div');
  host.setAttribute('data-whistleforge-widget', 'true');
  const shadow = host.attachShadow({ mode: 'open' });

  const style = document.createElement('style');
  style.textContent =
    '.wf-badge{font-family:system-ui,-apple-system,sans-serif;display:inline-flex;align-items:center;gap:10px;background:#0f172a;color:#f1f5f9;border:1px solid #14b8a6;border-radius:10px;padding:10px 14px;text-decoration:none;font-size:13px;box-shadow:0 4px 14px rgba(0,0,0,0.25)}' +
    '.wf-dot{width:10px;height:10px;border-radius:50%;background:#10b981;flex-shrink:0}' +
    '.wf-title{font-weight:700;display:block;color:#5eead4}' +
    '.wf-sub{font-size:11px;color:#94a3b8;display:block}';

  const link = document.createElement('a');
  link.className = 'wf-badge';
  link.href = `${serverOrigin.replace(/\/$/, '')}/drop`;
  link.target = '_blank';
  link.rel = 'noopener noreferrer';

  const dot = document.createElement('span');
  dot.className = 'wf-dot';
  const textWrap = document.createElement('span');
  const title = document.createElement('span');
  title.className = 'wf-title';
  title.textContent = 'Anonymous Speak-Up Channel';
  const sub = document.createElement('span');
  sub.className = 'wf-sub';
  sub.textContent = 'EU Directive 2019/1937 & SOX §301 • Zero-IP Encrypted';

  textWrap.appendChild(title);
  textWrap.appendChild(sub);
  link.appendChild(dot);
  link.appendChild(textWrap);
  shadow.appendChild(style);
  shadow.appendChild(link);

  if (currentScript && currentScript.parentNode) {
    currentScript.parentNode.insertBefore(host, currentScript.nextSibling);
  } else {
    document.body.appendChild(host);
  }

  fetch(`${serverOrigin.replace(/\/$/, '')}/api/public/channel-info`)
    .then((r) => (r.ok ? r.json() : null))
    .then((info) => {
      if (info && info.workspaceName) {
        title.textContent = `Speak Up — ${info.workspaceName}`;
      }
    })
    .catch(() => {
      // keep default static label
    });
})();
