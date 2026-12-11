'use strict';

(function () {
  if (typeof document === 'undefined' || !document.currentScript) return;
  const scriptEl = document.currentScript;
  const origin = scriptEl.getAttribute('data-capforge-url') || new URL(scriptEl.src).origin;

  const host = document.createElement('div');
  scriptEl.parentNode.insertBefore(host, scriptEl.nextSibling);
  const shadow = host.attachShadow({ mode: 'open' });

  const style = document.createElement('style');
  style.textContent = [
    '.cf-badge{font-family:-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif;display:inline-flex;align-items:center;gap:10px;padding:10px 14px;border-radius:10px;background:#0f172a;color:#e2e8f0;border:1px solid #27354f;font-size:13px;}',
    '.cf-dot{width:10px;height:10px;border-radius:50%;background:#10b981;}',
    '.cf-dot.warn{background:#f59e0b;}',
    '.cf-meta{color:#94a3b8;font-size:11px;}',
  ].join('');
  shadow.appendChild(style);

  const box = document.createElement('div');
  box.className = 'cf-badge';
  const dot = document.createElement('span');
  dot.className = 'cf-dot';
  const textWrap = document.createElement('div');
  const titleEl = document.createElement('div');
  titleEl.textContent = 'CapForge Governance Attestation';
  const metaEl = document.createElement('div');
  metaEl.className = 'cf-meta';
  metaEl.textContent = 'Verifying 409A & audit chain...';
  textWrap.appendChild(titleEl);
  textWrap.appendChild(metaEl);
  box.appendChild(dot);
  box.appendChild(textWrap);
  shadow.appendChild(box);

  fetch(`${origin.replace(/\/+$/, '')}/api/public/summary`)
    .then((r) => r.json())
    .then((data) => {
      titleEl.textContent = `${data.companyName || 'CapForge'} · Equity Governance Verified`;
      const ok = Boolean(data.active409aSafeHarbor && data.auditChainVerified);
      if (!ok) dot.classList.add('warn');
      metaEl.textContent = `409A Safe Harbor: ${data.active409aSafeHarbor ? 'ACTIVE' : 'PENDING'} · Health ${data.healthScore || 0}/100 · Consents: ${data.adoptedBoardConsents || 0}`;
    })
    .catch(() => {
      dot.classList.add('warn');
      metaEl.textContent = 'Unable to reach CapForge attestation endpoint';
    });
})();
