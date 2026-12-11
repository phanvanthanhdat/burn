'use strict';

(function () {
  const currentScript = document.currentScript;
  const serverOrigin =
    (currentScript && currentScript.getAttribute('data-kybforge-url')) ||
    (currentScript && new URL(currentScript.src).origin) ||
    window.location.origin;

  const host = document.createElement('div');
  host.setAttribute('data-kybforge-widget', 'true');
  const shadow = host.attachShadow({ mode: 'open' });

  const style = document.createElement('style');
  style.textContent =
    '.kf-badge{font-family:system-ui,-apple-system,sans-serif;display:inline-flex;align-items:center;gap:10px;background:#0f172a;color:#f1f5f9;border:1px solid #38bdf8;border-radius:10px;padding:10px 14px;text-decoration:none;font-size:13px;box-shadow:0 4px 14px rgba(0,0,0,0.25)}' +
    '.kf-dot{width:10px;height:10px;border-radius:50%;background:#10b981;flex-shrink:0}' +
    '.kf-title{font-weight:700;display:block;color:#7dd3fc}' +
    '.kf-sub{font-size:11px;color:#94a3b8;display:block}';

  const link = document.createElement('a');
  link.className = 'kf-badge';
  link.href = `${serverOrigin.replace(/\/$/, '')}/portal`;
  link.target = '_blank';
  link.rel = 'noopener noreferrer';

  const dot = document.createElement('span');
  dot.className = 'kf-dot';
  const textWrap = document.createElement('span');
  const title = document.createElement('span');
  title.className = 'kf-title';
  title.textContent = 'KYBForge Verified Onboarding';
  const sub = document.createElement('span');
  sub.className = 'kf-sub';
  sub.textContent = 'FinCEN CDD / EU AMLD6 • Ed25519 Signed';

  textWrap.appendChild(title);
  textWrap.appendChild(sub);
  link.appendChild(dot);
  link.appendChild(textWrap);
  shadow.appendChild(style);
  shadow.appendChild(link);

  if (currentScript && currentScript.parentNode) {
    currentScript.parentNode.insertBefore(host, currentScript.nextSibling);
  } else if (document.body) {
    document.body.appendChild(host);
  }

  fetch(`${serverOrigin.replace(/\/$/, '')}/api/public/trust-summary`)
    .then((r) => (r.ok ? r.json() : null))
    .then((info) => {
      if (info && typeof info.verifiedBusinesses === 'number') {
        sub.textContent = `${info.verifiedBusinesses} Verified B2B Entities • Audit Chain ${info.auditChainValid ? 'Intact' : 'Alert'}`;
      }
    })
    .catch(() => {
      // keep static fallback label
    });
})();
