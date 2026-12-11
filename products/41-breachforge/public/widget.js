'use strict';

(function () {
  const scriptEl = document.currentScript;
  const baseUrl = ((scriptEl && scriptEl.getAttribute('data-breachforge-url')) || window.location.origin).replace(/\/+$/, '');
  const targetSelector = scriptEl && scriptEl.getAttribute('data-target');

  const host = document.createElement('div');
  host.className = 'breachforge-trust-widget';
  const shadow = host.attachShadow({ mode: 'open' });

  const container = targetSelector ? document.querySelector(targetSelector) : null;
  if (container) {
    container.appendChild(host);
  } else if (scriptEl && scriptEl.parentNode) {
    scriptEl.parentNode.insertBefore(host, scriptEl.nextSibling);
  } else {
    document.body.appendChild(host);
  }

  function render(data, errorMsg) {
    const style = document.createElement('style');
    style.textContent = [
      '.bf-card{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;background:#0f172a;color:#f8fafc;border:1px solid #334155;border-radius:10px;padding:12px 14px;max-width:360px;font-size:12.5px;box-sizing:border-box;}',
      '.bf-top{display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:6px;}',
      '.bf-title{font-weight:700;font-size:13px;}',
      '.bf-badge{padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700;background:#064e3b;color:#6ee7b7;}',
      '.bf-badge.warn{background:#78350f;color:#fde68a;}',
      '.bf-badge.danger{background:#881337;color:#fda4af;}',
      '.bf-meta{color:#94a3b8;font-size:11.5px;line-height:1.4;}'
    ].join('');

    const card = document.createElement('div');
    card.className = 'bf-card';

    if (errorMsg || !data) {
      card.textContent = errorMsg || 'BreachForge status unavailable';
    } else {
      const top = document.createElement('div');
      top.className = 'bf-top';
      const title = document.createElement('div');
      title.className = 'bf-title';
      title.textContent = `${data.workspace} · Breach Readiness`;
      const badge = document.createElement('span');
      badge.className = `bf-badge${data.status === 'BREACH_SLA_AT_RISK' ? ' danger' : (data.status === 'ELEVATED_RESPONSE' ? ' warn' : '')}`;
      badge.textContent = `${data.readinessScore}/100 (${data.grade})`;
      top.appendChild(title);
      top.appendChild(badge);

      const meta = document.createElement('div');
      meta.className = 'bf-meta';
      meta.textContent = `Regimes: ${(data.supportedRegimes || []).join(' · ')} | Overdue Clocks: ${data.overdueClocks} | Audit Chain: ${data.auditChainValid ? 'Verified' : 'Check'}`;

      card.appendChild(top);
      card.appendChild(meta);
    }

    shadow.innerHTML = '';
    shadow.appendChild(style);
    shadow.appendChild(card);
  }

  fetch(`${baseUrl}/api/public/posture`)
    .then((r) => (r.ok ? r.json() : Promise.reject(new Error(`HTTP ${r.status}`))))
    .then((data) => render(data, null))
    .catch((err) => render(null, `BreachForge: ${err.message}`));
})();
